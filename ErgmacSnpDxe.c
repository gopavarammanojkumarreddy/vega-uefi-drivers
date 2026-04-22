/** @file
  ErgmacSnpDxe.c  –  EFI_SIMPLE_NETWORK_PROTOCOL implementation for the
                      C-DAC ERGMAC Gigabit Ethernet MAC IP Core.

  Architecture
  ─────────────
  The ERGMAC is a FIFO-based MAC (no DMA descriptor rings).

    TX path:   Write frame words → TX_DATA_FIFO
               Write byte length → TX_LENGTH_FIFO   (triggers transmission)
               Poll TX_STS_FIFO_STS[10] == 0 in GetStatus() → read TX_STATUS_FIFO
               Bit 31 of TX status = Transmit Done.

    RX path:   Poll RX_LEN_FIFO_STS[11] == 0 (FIFO not empty)
               Read frame length  from RX_LENGTH_FIFO
               Read (len+3)/4 words from RX_DATA_FIFO
               Read reception status from RX_STATUS_FIFO, check bit 31 (Valid).

  UEFI uses polling exclusively; hardware interrupts are not used.

  How the EDK2 network stack uses this driver
  ────────────────────────────────────────────
   MnpDxe
     └─ calls SNP.Transmit()   to push frames down
     └─ calls SNP.Receive()    to pull frames up
     └─ calls SNP.GetStatus()  to reclaim TX buffers

  Lifecycle state machine (per UEFI spec 2.x §24)
  ─────────────────────────────────────────────────
    Stopped ─Start()──► Started ─Initialize()──► Initialized
    Initialized ─Shutdown()──► Started ─Stop()──► Stopped
    Initialized ─Reset()──► Initialized

  References
  ──────────
    ERGMAC User Guide, C-DAC, July 2018.
    UEFI Specification 2.10, §24 Simple Network Protocol.
**/
// this is gmac without dma 
#include "ErgmacSnpDxe.h"

// ═══════════════════════════════════════════════════════════════════════════
//  Module globals
// ═══════════════════════════════════════════════════════════════════════════

/**
  Static device path placed on the handle we create.
  It identifies the ERGMAC by its MMIO range so the UEFI device model
  has a unique path to reference.
**/
STATIC ERGMAC_DEVICE_PATH mErgmacDevicePath = {
  // MEMMAP_DEVICE_PATH
  {
    {
      HARDWARE_DEVICE_PATH,
      HW_MEMMAP_DP,
      { sizeof (MEMMAP_DEVICE_PATH), 0 }
    },
    EfiMemoryMappedIO,
    (EFI_PHYSICAL_ADDRESS) ERGMAC_BASE,
    (EFI_PHYSICAL_ADDRESS)(ERGMAC_BASE + 0xFF)
  },
  // End-of-path node
  {
    END_DEVICE_PATH_TYPE,
    END_ENTIRE_DEVICE_PATH_SUBTYPE,
    { sizeof (EFI_DEVICE_PATH_PROTOCOL), 0 }
  }
};

// ═══════════════════════════════════════════════════════════════════════════
//  Internal hardware helpers
// ═══════════════════════════════════════════════════════════════════════════

/**
  Write the station MAC address into the ERGMAC address registers.

  The hardware stores the address in little-endian order within each 32-bit
  register word (verified empirically against the ERGMAC UG §4.3–4.4):
    ADDR_HIGH[31:0] = {Mac[3], Mac[2], Mac[1], Mac[0]}
    ADDR_LOW [15:0] = {Mac[5], Mac[4]}

  @param[in]  MacAddr   Six-byte MAC address array.
**/
STATIC VOID
ErgmacHwSetMacAddress (
  IN CONST UINT8  *MacAddr
  )
{
  ERGMAC_ADDR_HIGH_REG = ERGMAC_MAC_HIGH (MacAddr);
  ERGMAC_ADDR_LOW_REG  = ERGMAC_MAC_LOW  (MacAddr);
}

/**
  Flush any stale entries from the TX Status FIFO.
  Called before enabling TX so leftover statuses from a previous session
  do not confuse GetStatus().
**/
STATIC VOID
ErgmacHwDrainTxStatusFifo (VOID)
{
  // Bit 10 of TX_STS_FIFO_STS == 1 → FIFO empty.
  // Read and discard until empty.
  while ((ERGMAC_TX_STS_FIFO_STS & ERGMAC_TX_STS_FIFO_EMPTY) == 0) {
    (VOID) ERGMAC_TX_STATUS_FIFO;
  }
}

/**
  Apply the CONFIG_REG filter bits that correspond to a given SNP receive-
  filter mask, while preserving all other CONFIG_REG fields (speed, IFG, etc.).

  @param[in]  Drv        Driver context.
  @param[in]  SnpFilter  Combination of EFI_SIMPLE_NETWORK_RECEIVE_* bits.
**/
STATIC VOID
ErgmacHwApplyFilters (
  IN ERGMAC_DRIVER  *Drv,
  IN UINT32          SnpFilter
  )
{
  UINT32  Cfg;

  Cfg  = ERGMAC_CONFIG_REG;
  // Clear all filter bits.
  Cfg &= ~(ERGMAC_CFG_PROMISC | ERGMAC_CFG_MULTICAST |
           ERGMAC_CFG_BROADCAST | ERGMAC_CFG_UNICAST);

  if (SnpFilter & EFI_SIMPLE_NETWORK_RECEIVE_UNICAST) {
    Cfg |= ERGMAC_CFG_UNICAST;
  }
  if (SnpFilter & EFI_SIMPLE_NETWORK_RECEIVE_MULTICAST) {
    Cfg |= ERGMAC_CFG_MULTICAST;
  }
  if (SnpFilter & EFI_SIMPLE_NETWORK_RECEIVE_BROADCAST) {
    Cfg |= ERGMAC_CFG_BROADCAST;
  }
  // Promiscuous and promiscuous-multicast both set the PROMISC bit.
  if (SnpFilter & (EFI_SIMPLE_NETWORK_RECEIVE_PROMISCUOUS |
                   EFI_SIMPLE_NETWORK_RECEIVE_PROMISCUOUS_MULTICAST)) {
    Cfg |= ERGMAC_CFG_PROMISC;
  }

  ERGMAC_CONFIG_REG        = Cfg;
  Drv->CurrentFilterBits   = Cfg & (ERGMAC_CFG_PROMISC | ERGMAC_CFG_MULTICAST |
                                    ERGMAC_CFG_BROADCAST | ERGMAC_CFG_UNICAST);
}

/**
  Reset and fully initialise the ERGMAC hardware.
  Called from Initialize() and Reset().

  Sequence (per ERGMAC UG §3.1.1):
    1. Assert TX + RX software reset (auto-clearing bits).
    2. Program station MAC address.
    3. Enable TX + RX with desired filter settings.
    4. Allow PHY link to settle.

  @param[in]  Drv  Driver context (SnpMode.CurrentAddress and
                   CurrentFilterBits must already be set).
**/
// STATIC VOID
// ErgmacHwInit (
//   IN ERGMAC_DRIVER  *Drv
//   )
// {
//   UINT32  Cfg;

//   // ── Step 1: software reset (bits auto-clear after one cycle) ─────────────
//   ERGMAC_CONFIG_REG = ERGMAC_CFG_TX_SW_RST | ERGMAC_CFG_RX_SW_RST;
//   MicroSecondDelay (200);

//   // ── Step 2: MAC address ───────────────────────────────────────────────────
//   ErgmacHwSetMacAddress (Drv->SnpMode.CurrentAddress.Addr);

//   // ── Step 3: operational configuration ────────────────────────────────────
//   // Full duplex (bit 27 = 0), standard IFG, max-collision limit, PHY enabled.
//   Cfg  = ERGMAC_CFG_NORMAL;      // TX_EN | RX_EN | PHY_EN | IFG | COL defaults
//   // Re-apply whatever filter bits were in effect before the reset.
//   Cfg |= Drv->CurrentFilterBits;

//   ERGMAC_CONFIG_REG = Cfg;

//   // ── Step 4: drain stale TX statuses, let PHY settle ───────────────────────
//   ErgmacHwDrainTxStatusFifo ();
//   MicroSecondDelay (1000);       // 1 ms – PHY link negotiation margin

//   DEBUG ((DEBUG_INFO, "ErgmacSnp: HW initialised. CFG=0x%08x MAC=%02x:%02x:%02x:%02x:%02x:%02x\n",
//           Cfg,
//           Drv->SnpMode.CurrentAddress.Addr[0], Drv->SnpMode.CurrentAddress.Addr[1],
//           Drv->SnpMode.CurrentAddress.Addr[2], Drv->SnpMode.CurrentAddress.Addr[3],
//           Drv->SnpMode.CurrentAddress.Addr[4], Drv->SnpMode.CurrentAddress.Addr[5]));
// }
STATIC VOID
ErgmacHwInit (
  IN ERGMAC_DRIVER  *Drv
  )
{
  UINT32  Cfg;

  // ── Step 1: software reset (bits auto-clear after one cycle) ─────────────
  ERGMAC_CONFIG_REG = ERGMAC_CFG_TX_SW_RST | ERGMAC_CFG_RX_SW_RST;
  MicroSecondDelay (200);

  // ── Step 2: MAC address ───────────────────────────────────────────────────
  ErgmacHwSetMacAddress (Drv->SnpMode.CurrentAddress.Addr);

  // ── Step 3: operational configuration ────────────────────────────────────
  // Full duplex (bit 27 = 0), standard IFG, max-collision limit, PHY enabled.
  Cfg  = ERGMAC_CFG_NORMAL;      // TX_EN | RX_EN | PHY_EN | IFG | COL defaults
  // Re-apply whatever filter bits were in effect before the reset.
  Cfg |= Drv->CurrentFilterBits;

  // ── DEBUG: bypass MAC address filter to diagnose ADDR_ERR ────────────────
  // If RX frames start arriving with this line present but were previously
  // discarded with ADDR_ERR, the MAC address register byte order is wrong.
  // Remove this line once the correct ERGMAC_MAC_HIGH/LOW encoding is confirmed.

  Cfg |= ERGMAC_CFG_PROMISC; 
  ERGMAC_CONFIG_REG = Cfg;

  // ── Step 4: drain stale TX statuses, let PHY settle ───────────────────────
  ErgmacHwDrainTxStatusFifo ();
  MicroSecondDelay (1000);       // 1 ms – PHY link negotiation margin

  DEBUG ((DEBUG_INFO, "ErgmacSnp: HW initialised. CFG=0x%08x MAC=%02x:%02x:%02x:%02x:%02x:%02x\n",
          Cfg,
          Drv->SnpMode.CurrentAddress.Addr[0], Drv->SnpMode.CurrentAddress.Addr[1],
          Drv->SnpMode.CurrentAddress.Addr[2], Drv->SnpMode.CurrentAddress.Addr[3],
          Drv->SnpMode.CurrentAddress.Addr[4], Drv->SnpMode.CurrentAddress.Addr[5]));
}

/**
  Disable the TX and RX engines without touching filter or address settings.
  Used by Stop() and Shutdown().
**/
STATIC VOID
ErgmacHwDisable (VOID)
{
  UINT32  Cfg;
  Cfg  = ERGMAC_CONFIG_REG;
  Cfg &= ~(ERGMAC_CFG_TX_ENABLE | ERGMAC_CFG_RX_ENABLE | ERGMAC_CFG_PHY_ENABLE);
  ERGMAC_CONFIG_REG = Cfg;
}

/**
  Clear the TX pending-buffer ring.
  Called from Initialize() and Shutdown() to prevent stale pointers.

  @param[in]  Drv  Driver context.
**/
STATIC VOID
ErgmacClearTxQueue (
  IN ERGMAC_DRIVER  *Drv
  )
{
  ZeroMem (Drv->TxPendingBuf, sizeof (Drv->TxPendingBuf));
  Drv->TxHead         = 0;
  Drv->TxTail         = 0;
  Drv->TxPendingCount = 0;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Start
//  Transition: Stopped → Started
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpStart (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStarted) {
    return EFI_ALREADY_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkStopped) {
    return EFI_DEVICE_ERROR;
  }

  Drv->SnpMode.State = EfiSimpleNetworkStarted;
  DEBUG ((DEBUG_INFO, "ErgmacSnp: Started\n"));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Stop
//  Transition: Started or Initialized → Stopped
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpStop (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }

  ErgmacHwDisable ();
  ErgmacClearTxQueue (Drv);
  Drv->SnpMode.State       = EfiSimpleNetworkStopped;
  Drv->SnpMode.MediaPresent = FALSE;
  DEBUG ((DEBUG_INFO, "ErgmacSnp: Stopped\n"));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Initialize
//  Transition: Started → Initialized
//  Hardware reset + full configuration.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpInitialize (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN UINTN                         ExtraRxBufferSize  OPTIONAL,
  IN UINTN                         ExtraTxBufferSize  OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State == EfiSimpleNetworkInitialized) {
    return EFI_SUCCESS;   // idempotent
  }

  ErgmacClearTxQueue (Drv);
  ErgmacHwInit (Drv);

  Drv->SnpMode.State        = EfiSimpleNetworkInitialized;
  Drv->SnpMode.MediaPresent = TRUE;   // assume link up; add MDIO PHY check if needed
  DEBUG ((DEBUG_INFO, "ErgmacSnp: Initialized\n"));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Reset
//  Stay in Initialized; re-init hardware.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpReset (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN BOOLEAN                       ExtendedVerification
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  ErgmacClearTxQueue (Drv);
  ErgmacHwInit (Drv);
  DEBUG ((DEBUG_INFO, "ErgmacSnp: Reset\n"));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Shutdown
//  Transition: Initialized → Started  (HW disabled, no traffic)
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpShutdown (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  ErgmacHwDisable ();
  ErgmacClearTxQueue (Drv);
  Drv->SnpMode.State        = EfiSimpleNetworkStarted;
  Drv->SnpMode.MediaPresent = FALSE;
  DEBUG ((DEBUG_INFO, "ErgmacSnp: Shutdown\n"));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: ReceiveFilters
//  Dynamically adjust which frame types the MAC accepts.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpReceiveFilters (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN UINT32                        Enable,
  IN UINT32                        Disable,
  IN BOOLEAN                       ResetMcastFilter,
  IN UINTN                         McastFilterCnt   OPTIONAL,
  IN EFI_MAC_ADDRESS              *McastFilter      OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;
  UINT32          NewFilter;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  // Validate filter bits against what the hardware supports.
  if ((Enable | Disable) & ~Drv->SnpMode.ReceiveFilterMask) {
    return EFI_INVALID_PARAMETER;
  }

  // Validate multicast list size.
  if ((McastFilter != NULL) && (McastFilterCnt > ERGMAC_MAX_MCAST_FILTER)) {
    return EFI_INVALID_PARAMETER;
  }

  // Compute the new filter: current | Enable, then clear Disable.
  NewFilter  = (Drv->SnpMode.ReceiveFilterSetting | Enable) & ~Disable;

  // If multicast is requested and a list is provided, program the CAM.
  // Per ERGMAC UG §3.1.3, receiver must be disabled while writing CAM.
  if ((NewFilter & EFI_SIMPLE_NETWORK_RECEIVE_MULTICAST) &&
      (McastFilter != NULL) && (McastFilterCnt > 0) && !ResetMcastFilter) {
    UINT32   High, Low;
    UINTN    Idx;
    UINT32   CfgSave;

    // Disable receiver while writing CAM (UG §3.1.3 requirement).
    CfgSave = ERGMAC_CONFIG_REG;
    ERGMAC_CONFIG_REG = CfgSave & ~ERGMAC_CFG_RX_ENABLE;

    // Each entry = 6 bytes split as high-4 / low-2 written sequentially.
    // The CAM address register is at offset 0x0C (hash table address).
    // Write all entries starting from slot 0.
    for (Idx = 0; Idx < McastFilterCnt; Idx++) {
      UINT8 *M = McastFilter[Idx].Addr;
      High = ERGMAC_MAC_HIGH (M);
      Low  = ERGMAC_MAC_LOW  (M);
      // Write to hash table: address 0x0C selects the CAM write register.
      // UG Fig 9: write High then Low for each entry sequentially.
      ERGMAC_REG (0x0C) = High;
      ERGMAC_REG (0x0C) = Low;
      CopyMem (&Drv->SnpMode.MCastFilter[Idx], &McastFilter[Idx],
               sizeof (EFI_MAC_ADDRESS));
    }
    Drv->SnpMode.MCastFilterCount = (UINT32) McastFilterCnt;

    // Re-enable receiver.
    ERGMAC_CONFIG_REG = CfgSave;
  }

  if (ResetMcastFilter) {
    Drv->SnpMode.MCastFilterCount = 0;
    ZeroMem (Drv->SnpMode.MCastFilter,
             sizeof (Drv->SnpMode.MCastFilter));
    // Clear multicast from requested filter.
    NewFilter &= ~EFI_SIMPLE_NETWORK_RECEIVE_MULTICAST;
  }

  // Apply to hardware and record.
  ErgmacHwApplyFilters (Drv, NewFilter);
  Drv->SnpMode.ReceiveFilterSetting = NewFilter;

  DEBUG ((DEBUG_INFO, "ErgmacSnp: ReceiveFilters → 0x%08x\n", NewFilter));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: StationAddress
//  Change the MAC address (or restore the permanent one).
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpStationAddress (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN BOOLEAN                       Reset,
  IN EFI_MAC_ADDRESS              *New  OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  if (Reset) {
    // Restore the permanent (factory) address.
    CopyMem (&Drv->SnpMode.CurrentAddress,
             &Drv->SnpMode.PermanentAddress,
             sizeof (EFI_MAC_ADDRESS));
  } else {
    if (New == NULL) {
      return EFI_INVALID_PARAMETER;
    }
    CopyMem (&Drv->SnpMode.CurrentAddress, New, sizeof (EFI_MAC_ADDRESS));
  }

  ErgmacHwSetMacAddress (Drv->SnpMode.CurrentAddress.Addr);
  DEBUG ((DEBUG_INFO, "ErgmacSnp: StationAddress set to %02x:%02x:%02x:%02x:%02x:%02x\n",
          Drv->SnpMode.CurrentAddress.Addr[0], Drv->SnpMode.CurrentAddress.Addr[1],
          Drv->SnpMode.CurrentAddress.Addr[2], Drv->SnpMode.CurrentAddress.Addr[3],
          Drv->SnpMode.CurrentAddress.Addr[4], Drv->SnpMode.CurrentAddress.Addr[5]));
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Statistics
//  Read hardware event counters into EFI_NETWORK_STATISTICS.
//  ERGMAC counters are read-only (no hardware reset capability).
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpStatistics (
  IN     EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN     BOOLEAN                       Reset,
  IN OUT UINTN                        *StatisticsSize   OPTIONAL,
     OUT EFI_NETWORK_STATISTICS       *StatisticsTable  OPTIONAL
  )
{
  ERGMAC_DRIVER          *Drv;
  EFI_NETWORK_STATISTICS  Stats;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  // ERGMAC has no mechanism to reset its statistical counters.
  if (Reset) {
    return EFI_UNSUPPORTED;
  }

  // If caller only wants the size, return it.
  if (StatisticsSize == NULL) {
    return EFI_SUCCESS;
  }

  SetMem (&Stats, sizeof (Stats), 0xFF);   // Mark all fields as unsupported.

  // Populate what ERGMAC counters directly map to.
Stats.TxGoodFrames    = ERGMAC_STAT_TX_OK;
Stats.TxTotalFrames   = ERGMAC_STAT_TX_OK
                      + ERGMAC_STAT_TX_SINGLE_COL
                      + ERGMAC_STAT_TX_MULTI_COL
                      + ERGMAC_STAT_TX_LATE_COL
                      + ERGMAC_STAT_TX_EXC_COL
                      + ERGMAC_STAT_TX_TOO_SHORT
                      + ERGMAC_STAT_TX_TOO_LONG
                      + ERGMAC_STAT_TX_UNDERRUN;
// Frames aborted before wire transmission:
Stats.TxDroppedFrames = ERGMAC_STAT_TX_UNDERRUN
                      + ERGMAC_STAT_TX_EXC_COL
                      + ERGMAC_STAT_TX_LATE_COL
                      + ERGMAC_STAT_TX_TOO_SHORT
                      + ERGMAC_STAT_TX_TOO_LONG;
// No EFI_NETWORK_STATISTICS fields for per-collision-type counts;
// those bytes stay 0xFF (unsupported) from the SetMem above.
Stats.RxGoodFrames    = ERGMAC_STAT_RX_OK;
Stats.RxTotalFrames   = ERGMAC_STAT_RX_OK
                      + ERGMAC_STAT_RX_CRC_ERR
                      + ERGMAC_STAT_RX_LEN_ERR
                      + ERGMAC_STAT_RX_TOO_SHORT
                      + ERGMAC_STAT_RX_TOO_LONG;
Stats.RxCrcErrorFrames = ERGMAC_STAT_RX_CRC_ERR;
Stats.RxDroppedFrames  = ERGMAC_STAT_RX_MISSED;

  // Return as many bytes as the caller can hold.
  UINTN  CopySize = MIN (*StatisticsSize, sizeof (Stats));
  if (StatisticsTable != NULL) {
    CopyMem (StatisticsTable, &Stats, CopySize);
  }

  if (*StatisticsSize < sizeof (Stats)) {
    *StatisticsSize = sizeof (Stats);
    return EFI_BUFFER_TOO_SMALL;
  }

  *StatisticsSize = sizeof (Stats);
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: McastIpToMac
//  Standard IP multicast → Ethernet multicast address conversion.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpMcastIpToMac (
  IN  EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN  BOOLEAN                       IPv6,
  IN  EFI_IP_ADDRESS               *IP,
  OUT EFI_MAC_ADDRESS              *MAC
  )
{
  if ((This == NULL) || (IP == NULL) || (MAC == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  if (IPv6) {
    // RFC 2464: map last 32 bits of IPv6 group address.
    MAC->Addr[0] = 0x33;
    MAC->Addr[1] = 0x33;
    MAC->Addr[2] = IP->v6.Addr[12];
    MAC->Addr[3] = IP->v6.Addr[13];
    MAC->Addr[4] = IP->v6.Addr[14];
    MAC->Addr[5] = IP->v6.Addr[15];
  } else {
    // RFC 1112: OUI 01:00:5E, low 23 bits of IPv4 group address.
    MAC->Addr[0] = 0x01;
    MAC->Addr[1] = 0x00;
    MAC->Addr[2] = 0x5E;
    MAC->Addr[3] = IP->v4.Addr[1] & 0x7F;
    MAC->Addr[4] = IP->v4.Addr[2];
    MAC->Addr[5] = IP->v4.Addr[3];
  }
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: NvData
//  ERGMAC has no NVRAM; return unsupported.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpNvData (
  IN EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN BOOLEAN                       ReadWrite,
  IN UINTN                         Offset,
  IN UINTN                         BufferSize,
  IN OUT VOID                     *Buffer
  )
{
  return EFI_UNSUPPORTED;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: GetStatus
//  Return completed TX buffer pointers and (optionally) interrupt status.
//
//  TX completion model
//  ───────────────────
//  Transmit() writes the frame into the TX DATA FIFO and its length into the
//  TX LENGTH FIFO (which triggers transmission), then stores the caller's
//  buffer pointer in a circular ring.
//
//  Here, we poll the TX STATUS FIFO: once the hardware has finished sending
//  the frame it pushes a 32-bit status word (bit 31 = Transmit Done) into
//  the TX Status FIFO.  We match one status word to one pending buffer entry
//  and return it via *TxBuf.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpGetStatus (
  IN  EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  OUT UINT32                       *InterruptStatus  OPTIONAL,
  OUT VOID                        **TxBuf            OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;
  UINT32          TxSts;
  BOOLEAN         HwReportedError;

  if (This == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  // No hardware interrupts used in UEFI polling model.
  if (InterruptStatus != NULL) {
    *InterruptStatus = 0;
  }

  //
  // Drain ALL available TX status FIFO entries.
  //
  // The ERGMAC TX Data FIFO holds the frame data itself (not a DMA pointer),
  // so the caller's buffer is no longer referenced by hardware the moment
  // Transmit() returns.  We drain status entries here purely for error logging;
  // buffer reclaim is not gated on them.
  //
  // Bit 10 of TX_STS_FIFO_STS: 0 = entries present, 1 = FIFO empty.
  //
  HwReportedError = FALSE;
  while ((ERGMAC_TX_STS_FIFO_STS & BIT10) == 0) {
    TxSts = ERGMAC_TX_STATUS_FIFO;
    if ((TxSts & ERGMAC_TXSTS_DONE) == 0) {
      HwReportedError = TRUE;
      DEBUG ((DEBUG_WARN,
              "ErgmacSnp: TX HW error – status=0x%08x (Abort=%d Late=%d ExcCol=%d Short=%d Long=%d Underrun=%d)\n",
              TxSts,
              !!(TxSts & ERGMAC_TXSTS_ABORT),
              !!(TxSts & ERGMAC_TXSTS_LATE_COL),
              !!(TxSts & ERGMAC_TXSTS_EXC_COL),
              !!(TxSts & ERGMAC_TXSTS_TOO_SHORT),
              !!(TxSts & ERGMAC_TXSTS_TOO_LONG),
              !!(TxSts & ERGMAC_TXSTS_UNDERRUN)));
    }
  }
  (VOID) HwReportedError;

  //
  // Return the oldest pending TX buffer to the caller.
  //
  // Safe to do unconditionally: Transmit() copied all frame bytes into the
  // hardware FIFO before recording the buffer pointer, so the hardware holds
  // no reference to this memory.  Returning it here lets MNP free or reuse
  // it immediately, keeping the queue from filling up.
  //
  if (TxBuf != NULL) {
    if (Drv->TxPendingCount > 0) {
      *TxBuf = Drv->TxPendingBuf[Drv->TxTail];
      Drv->TxPendingBuf[Drv->TxTail] = NULL;
      Drv->TxTail         = (Drv->TxTail + 1) % ERGMAC_TX_QUEUE_DEPTH;
      Drv->TxPendingCount--;
      DEBUG ((DEBUG_VERBOSE,
              "ErgmacSnp: GetStatus() reclaimed TxBuf=0x%p  Pending=%lu\n",
              *TxBuf, (UINT64)Drv->TxPendingCount));
    } else {
      *TxBuf = NULL;
    }
  }

  Drv->SnpMode.MediaPresent = TRUE;
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Transmit
//  Build and push one Ethernet frame into the TX FIFO.
//
//  The ERGMAC TX path (ERGMAC UG §3.1.1, Fig. 7):
//    1. Write frame data word-by-word to TX_DATA_FIFO (0xFC).
//    2. Write frame byte-length to TX_LENGTH_FIFO (0xF8).  ← triggers TX.
//  Hardware appends CRC automatically (Client FCS bit is 0 in our config).
//
//  If HeaderSize != 0 the caller wants us to prepend the 14-byte Ethernet
//  header from {DstAddr, SrcAddr, Protocol} before the payload in Buffer.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpTransmit (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN UINTN                          HeaderSize,
  IN UINTN                          BufferSize,
  IN VOID                          *Buffer,
  IN EFI_MAC_ADDRESS               *SrcAddr    OPTIONAL,
  IN EFI_MAC_ADDRESS               *DstAddr    OPTIONAL,
  IN UINT16                        *Protocol   OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;
  UINT8          *Frame;
  UINTN           FrameLen;
  UINT32         *WordPtr;
  UINTN           WordCount;
  UINTN           Idx;
  // UINT32          LastWord;
  // UINTN           TimeOut;


//  DEBUG ((DEBUG_INFO, "ErgmacSnp: Transmit() called, FrameLen=%lu PendingCount=%lu\n",
//         (UINT64) FrameLen, (UINT64) Drv->TxPendingCount));

  if ((This == NULL) || (Buffer == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  if (Drv->TxPendingCount >= ERGMAC_TX_QUEUE_DEPTH) {
    return EFI_NOT_READY;
  }

  if (BufferSize > ERGMAC_MAX_PKT_SIZE) {
    return EFI_BAD_BUFFER_SIZE;
  }
  if ((HeaderSize != 0) && (HeaderSize != Drv->SnpMode.MediaHeaderSize)) {
    return EFI_INVALID_PARAMETER;
  }
  if ((HeaderSize != 0) && ((DstAddr == NULL) || (Protocol == NULL))) {
    return EFI_INVALID_PARAMETER;
  }

  Frame    = (UINT8 *) Buffer;
  FrameLen = BufferSize;

 DEBUG ((DEBUG_INFO, "ErgmacSnp: Transmit() called, FrameLen=%lu PendingCount=%lu\n",
        (UINT64) FrameLen, (UINT64) Drv->TxPendingCount));  

  // ── Build Ethernet header in-place if requested ───────────────────────────
  if (HeaderSize != 0) {
    CopyMem (Frame,     DstAddr->Addr, NET_ETHER_ADDR_LEN);
    CopyMem (Frame + 6, (SrcAddr != NULL) ? SrcAddr->Addr
                                           : Drv->SnpMode.CurrentAddress.Addr,
             NET_ETHER_ADDR_LEN);
    Frame[12] = (UINT8) (*Protocol >> 8);
    Frame[13] = (UINT8) (*Protocol & 0xFF);
  }

  // ── Check TX Data FIFO has space ──────────────────────────────────────────
  if (ERGMAC_TX_DATA_FIFO_STS & ERGMAC_TX_DATA_FIFO_FULL) {
    DEBUG ((DEBUG_WARN, "ErgmacSnp: TX Data FIFO full – deferring\n"));
    return EFI_NOT_READY;
  }

// ── Write complete 32-bit words ───────────────────────────────────────────
  WordPtr   = (UINT32 *) Frame;
  WordCount = FrameLen >> 2;
  for (Idx = 0; Idx < WordCount; Idx++) {
    ERGMAC_TX_DATA_FIFO = WordPtr[Idx];
  }

  // ── Write trailing 1–3 bytes, zero-padded ────────────────────────────────
  if (FrameLen & 3) {
    UINT32 LastWord = 0;
    CopyMem (&LastWord, Frame + (WordCount << 2), FrameLen & 3);
    ERGMAC_TX_DATA_FIFO = LastWord;
  }

  // ── Trigger transmission — write byte length ──────────────────────────────
  // DO NOT poll TX_LEN_FIFO here. ERGMAC is copy-into-FIFO: the hardware
  // owns the frame the moment this write completes. Polling here freezes
  // the event loop and prevents Receive() from consuming ARP replies.
  ERGMAC_TX_LENGTH_FIFO = (UINT32) FrameLen;

  DEBUG ((DEBUG_INFO,
          "ErgmacSnp: TX %lu bytes  DST=%02x:%02x:%02x:%02x:%02x:%02x"
          "  SRC=%02x:%02x:%02x:%02x:%02x:%02x  type=%04x\n",
          (UINT64) FrameLen,
          Frame[0],Frame[1],Frame[2],Frame[3],Frame[4],Frame[5],
          Frame[6],Frame[7],Frame[8],Frame[9],Frame[10],Frame[11],
          (Frame[12]<<8)|Frame[13]));

  // ── Enqueue buffer pointer for GetStatus() ────────────────────────────────
  Drv->TxPendingBuf[Drv->TxHead] = Buffer;
  Drv->TxHead         = (Drv->TxHead + 1) % ERGMAC_TX_QUEUE_DEPTH;
  Drv->TxPendingCount++;
  return EFI_SUCCESS;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SNP: Receive
//  Pull one frame from the RX FIFO into the caller's buffer.
//
//  The ERGMAC RX path (ERGMAC UG §4.17, §4.20):
//    1. Poll RX_LEN_FIFO_STS[11] → 0 means a frame is available.
//    2. Read byte length from RX_LENGTH_FIFO (0xEC).
//    3. Read (length+3)/4 words from RX_DATA_FIFO (0xF0).
//    4. Read reception status from RX_STATUS_FIFO (0xE8).
//       Bit 31 (VALID) = 1 → frame is good.  If 0, discard and retry.
//  The three FIFOs (Data, Length, Status) always advance together per frame.
// ═══════════════════════════════════════════════════════════════════════════


EFI_STATUS
EFIAPI
ErgmacSnpReceive (
  IN     EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  OUT    UINTN                        *HeaderSize  OPTIONAL,
  IN OUT UINTN                        *BufferSize,
     OUT VOID                         *Buffer,
     OUT EFI_MAC_ADDRESS              *SrcAddr     OPTIONAL,
     OUT EFI_MAC_ADDRESS              *DstAddr     OPTIONAL,
     OUT UINT16                       *Protocol    OPTIONAL
  )
{
  ERGMAC_DRIVER  *Drv;
  UINTN           FrameLen;
  UINTN           WordCount;
  UINT32         *WordPtr;
  UINT8          *Frame;
  UINTN           Idx;

  if ((This == NULL) || (BufferSize == NULL) || (Buffer == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  Drv = ERGMAC_DRIVER_FROM_SNP (This);

  if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
    return EFI_NOT_STARTED;
  }
  if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
    return EFI_DEVICE_ERROR;
  }

  // ── Poll: is any frame available? ────────────────────────────────────────
  // BIT11 of RX_LEN_FIFO_STS = 1 → FIFO empty, no frame ready.
  if ((ERGMAC_RX_LEN_FIFO_STS & ERGMAC_RX_LEN_FIFO_EMPTY) != 0) {
    return EFI_NOT_READY;
  }

  // ── Step 1: Read frame length (one read only — this pops the FIFO) ───────
  FrameLen = (UINTN) ERGMAC_RX_LENGTH_FIFO;

  DEBUG ((DEBUG_INFO, "ErgmacSnp: RX frame available, len=%lu\n",
          (UINT64) FrameLen));

  if (FrameLen == 0 || FrameLen > ERGMAC_MAX_PKT_SIZE) {
    DEBUG ((DEBUG_WARN, "ErgmacSnp: RX bogus length %lu – discarding\n",
            (UINT64) FrameLen));
    return EFI_NOT_READY;
  }

  // ── Step 2: Size check ────────────────────────────────────────────────────
  if (*BufferSize < FrameLen) {
    // Drain Data FIFO to keep it consistent.
    WordCount = (FrameLen + 3) >> 2;
    for (Idx = 0; Idx < WordCount; Idx++) {
      (VOID) ERGMAC_RX_DATA_FIFO;
    }
    *BufferSize = FrameLen;
    return EFI_BUFFER_TOO_SMALL;
  }

  // ── Step 3: Read frame data ───────────────────────────────────────────────
  WordPtr   = (UINT32 *) Buffer;
  WordCount = (FrameLen + 3) >> 2;
  for (Idx = 0; Idx < WordCount; Idx++) {
    WordPtr[Idx] = ERGMAC_RX_DATA_FIFO;
  }

  // ── Step 4: Consume matching RX Status FIFO entry ─────────────────────────
  // The data, length, and status FIFOs advance together one entry per frame.
  // Not reading the status FIFO causes it to overflow after ~256 frames,
  // after which the hardware silently discards incoming frames.
  {
    UINT32 RxSts = ERGMAC_RX_STATUS_FIFO;   // offset 0xE8
    if ((RxSts & ERGMAC_RXSTS_VALID) == 0) {
      DEBUG ((DEBUG_WARN,
              "ErgmacSnp: RX frame invalid (sts=0x%08x) – discarding\n", RxSts));
      *BufferSize = 0;
      return EFI_NOT_READY;
    }
  }

  // ── Step 5: Parse Ethernet header ────────────────────────────────────────
  Frame = (UINT8 *) Buffer;
  DEBUG ((DEBUG_INFO,
          "ErgmacSnp: RX %lu bytes  DST=%02x:%02x:%02x:%02x:%02x:%02x"
          "  SRC=%02x:%02x:%02x:%02x:%02x:%02x  type=%04x\n",
          (UINT64) FrameLen,
          Frame[0],Frame[1],Frame[2],Frame[3],Frame[4],Frame[5],
          Frame[6],Frame[7],Frame[8],Frame[9],Frame[10],Frame[11],
          (UINT32)((Frame[12]<<8)|Frame[13])));

  if (DstAddr != NULL) {
    CopyMem (DstAddr->Addr, Frame + 0, NET_ETHER_ADDR_LEN);
  }
  if (SrcAddr != NULL) {
    CopyMem (SrcAddr->Addr, Frame + 6, NET_ETHER_ADDR_LEN);
  }
  if (Protocol != NULL) {
    *Protocol = (UINT16) ((Frame[12] << 8) | Frame[13]);
  }
  if (HeaderSize != NULL) {
    *HeaderSize = Drv->SnpMode.MediaHeaderSize;
  }

  *BufferSize = FrameLen;
  return EFI_SUCCESS;
}


// EFI_STATUS
// EFIAPI
// ErgmacSnpReceive (
//   IN     EFI_SIMPLE_NETWORK_PROTOCOL  *This,
//   OUT    UINTN                        *HeaderSize  OPTIONAL,
//   IN OUT UINTN                        *BufferSize,
//      OUT VOID                         *Buffer,
//      OUT EFI_MAC_ADDRESS              *SrcAddr     OPTIONAL,
//      OUT EFI_MAC_ADDRESS              *DstAddr     OPTIONAL,
//      OUT UINT16                       *Protocol    OPTIONAL
//   )
// {
//   ERGMAC_DRIVER  *Drv;
//   UINTN           FrameLen;
//   UINTN           WordCount;
//   UINT32         *WordPtr;
//   UINT32          RxStatus;
//   UINT8          *Frame;
//   UINTN           Idx;

//   if ((This == NULL) || (BufferSize == NULL) || (Buffer == NULL)) {
//     return EFI_INVALID_PARAMETER;
//   }
//   Drv = ERGMAC_DRIVER_FROM_SNP (This);

//   if (Drv->SnpMode.State == EfiSimpleNetworkStopped) {
//     return EFI_NOT_STARTED;
//   }
//   if (Drv->SnpMode.State != EfiSimpleNetworkInitialized) {
//     return EFI_DEVICE_ERROR;
//   }

//   // ── Poll: is any frame available? ────────────────────────────────────────
//   // Bit 11 of RX_LEN_FIFO_STS = 1 means the length FIFO is empty (no frame).
//   if ((ERGMAC_RX_LEN_FIFO_STS & ERGMAC_RX_LEN_FIFO_EMPTY) != 0) {
//     return EFI_NOT_READY;
//   }

//   // ── Read frame length ────────────────────────────────────────────────────
//   FrameLen = (UINTN) ERGMAC_RX_LENGTH_FIFO;

//   // ── Size check before we start consuming the data FIFO ───────────────────
//   if (*BufferSize < FrameLen) {
//     // Must drain the FIFOs so they remain consistent for the next call.
//     WordCount = (FrameLen + 3) >> 2;
//     for (Idx = 0; Idx < WordCount; Idx++) {
//       (VOID) ERGMAC_RX_DATA_FIFO;
//     }
//     (VOID) ERGMAC_RX_STATUS_FIFO;  // consume matching status entry

//     *BufferSize = FrameLen;
//     return EFI_BUFFER_TOO_SMALL;
//   }

//   // ── Read frame data ──────────────────────────────────────────────────────
//   WordPtr   = (UINT32 *) Buffer;
//   WordCount = (FrameLen + 3) >> 2;

//   for (Idx = 0; Idx < WordCount; Idx++) {
//     WordPtr[Idx] = ERGMAC_RX_DATA_FIFO;
//   }

//   // ── Read and validate reception status ──────────────────────────────────
//   // Bit 31 (ERGMAC_RXSTS_VALID) = 1 → frame received without error.
//   RxStatus = ERGMAC_RX_STATUS_FIFO;
//   if ((RxStatus & ERGMAC_RXSTS_VALID) == 0) {
//     DEBUG ((DEBUG_WARN, "ErgmacSnp: RX frame invalid, status=0x%08x – discarding\n",
//             RxStatus));
//     return EFI_NOT_READY;   // data already consumed; caller retries
//   }

//   // ── Parse Ethernet header ────────────────────────────────────────────────
//   Frame = (UINT8 *) Buffer;

//   if (DstAddr != NULL) {
//     CopyMem (DstAddr->Addr, Frame + 0, NET_ETHER_ADDR_LEN);
//   }
//   if (SrcAddr != NULL) {
//     CopyMem (SrcAddr->Addr, Frame + 6, NET_ETHER_ADDR_LEN);
//   }
//   if (Protocol != NULL) {
//     // EtherType is big-endian on the wire.
//     *Protocol = (UINT16) ((Frame[12] << 8) | Frame[13]);
//   }
//   if (HeaderSize != NULL) {
//     *HeaderSize = Drv->SnpMode.MediaHeaderSize;   // 14 bytes
//   }

//   *BufferSize = FrameLen;

//   DEBUG ((DEBUG_VERBOSE, "ErgmacSnp: RX %lu bytes (sts=0x%08x)\n",
//           (UINT64) FrameLen, RxStatus));
//   return EFI_SUCCESS;
// }

// ═══════════════════════════════════════════════════════════════════════════
//  Driver Entry Point
//  Called once by the UEFI DXE core when the driver image is loaded.
//  Allocates the private context, fills in the SNP mode block, wires up all
//  function pointers, and installs SNP + DevicePath on a fresh handle.
// ═══════════════════════════════════════════════════════════════════════════

EFI_STATUS
EFIAPI
ErgmacSnpEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS      Status;
  ERGMAC_DRIVER  *Drv;
  EFI_HANDLE      Handle;

  // ── Allocate and zero private context ────────────────────────────────────
  Drv = AllocateZeroPool (sizeof (ERGMAC_DRIVER));
  if (Drv == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  Drv->Signature = ERGMAC_SNP_SIGNATURE;

  // ── Permanent / default MAC address ──────────────────────────────────────
  // In a production board, read this from hardware fuses, SPI EEPROM, or PCD.
  // Here we use the same value the bring-up test hardcoded.
  {
    UINT8 DefMac[] = ERGMAC_DEFAULT_MAC;
    CopyMem (Drv->SnpMode.PermanentAddress.Addr, DefMac, NET_ETHER_ADDR_LEN);
    CopyMem (Drv->SnpMode.CurrentAddress.Addr,   DefMac, NET_ETHER_ADDR_LEN);
  }

  // ── Fill in EFI_SIMPLE_NETWORK_MODE ──────────────────────────────────────
  Drv->SnpMode.State                 = EfiSimpleNetworkStopped;
  Drv->SnpMode.HwAddressSize         = NET_ETHER_ADDR_LEN;        // 6
  Drv->SnpMode.MediaHeaderSize       = 14;                         // DA+SA+Type
  Drv->SnpMode.MaxPacketSize         = ERGMAC_MAX_PKT_SIZE;
  Drv->SnpMode.NvRamSize             = 0;                          // no NVRAM
  Drv->SnpMode.NvRamAccessSize       = 0;
  Drv->SnpMode.ReceiveFilterMask     =
      EFI_SIMPLE_NETWORK_RECEIVE_UNICAST              |
      EFI_SIMPLE_NETWORK_RECEIVE_MULTICAST            |
      EFI_SIMPLE_NETWORK_RECEIVE_BROADCAST            |
      EFI_SIMPLE_NETWORK_RECEIVE_PROMISCUOUS          |
      EFI_SIMPLE_NETWORK_RECEIVE_PROMISCUOUS_MULTICAST;
  // Default: accept unicast + broadcast.
  Drv->SnpMode.ReceiveFilterSetting  =
      EFI_SIMPLE_NETWORK_RECEIVE_UNICAST |
      EFI_SIMPLE_NETWORK_RECEIVE_BROADCAST;
  Drv->CurrentFilterBits             =
      ERGMAC_CFG_UNICAST | ERGMAC_CFG_BROADCAST;
  Drv->SnpMode.MaxMCastFilterCount   = ERGMAC_MAX_MCAST_FILTER;
  Drv->SnpMode.MCastFilterCount      = 0;
  Drv->SnpMode.IfType                = NET_IFTYPE_ETHERNET;        // 1
  Drv->SnpMode.MacAddressChangeable  = TRUE;
  Drv->SnpMode.MultipleTxSupported   = TRUE;    // FIFO can hold several frames
  Drv->SnpMode.MediaPresentSupported = TRUE;
  Drv->SnpMode.MediaPresent          = FALSE;

  // Broadcast MAC = FF:FF:FF:FF:FF:FF
  SetMem (&Drv->SnpMode.BroadcastAddress, sizeof (EFI_MAC_ADDRESS), 0xFF);

  // ── Wire up SNP function pointers ────────────────────────────────────────
  Drv->Snp.Revision       = EFI_SIMPLE_NETWORK_PROTOCOL_REVISION;
  Drv->Snp.Start          = ErgmacSnpStart;
  Drv->Snp.Stop           = ErgmacSnpStop;
  Drv->Snp.Initialize     = ErgmacSnpInitialize;
  Drv->Snp.Reset          = ErgmacSnpReset;
  Drv->Snp.Shutdown       = ErgmacSnpShutdown;
  Drv->Snp.ReceiveFilters = ErgmacSnpReceiveFilters;
  Drv->Snp.StationAddress = ErgmacSnpStationAddress;
  Drv->Snp.Statistics     = ErgmacSnpStatistics;
  Drv->Snp.MCastIpToMac   = ErgmacSnpMcastIpToMac;
  Drv->Snp.NvData         = ErgmacSnpNvData;
  Drv->Snp.GetStatus      = ErgmacSnpGetStatus;
  Drv->Snp.Transmit       = ErgmacSnpTransmit;
  Drv->Snp.Receive        = ErgmacSnpReceive;
  Drv->Snp.WaitForPacket  = NULL;   // optional event; NULL is valid
  Drv->Snp.Mode          = &Drv->SnpMode;

  // ── Copy device path template into context ────────────────────────────────
  CopyMem (&Drv->DevicePath, &mErgmacDevicePath, sizeof (ERGMAC_DEVICE_PATH));

  // ── Initialise TX ring ────────────────────────────────────────────────────
  ErgmacClearTxQueue (Drv);

  // ── Install protocols on a new handle ────────────────────────────────────
  // Installing both SNP and DevicePath on the same handle is the standard
  // pattern; MNP and the network applications locate SNP via its GUID.
  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiSimpleNetworkProtocolGuid,  &Drv->Snp,
                  &gEfiDevicePathProtocolGuid,      &Drv->DevicePath,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "ErgmacSnp: InstallMultipleProtocolInterfaces failed: %r\n",
            Status));
    FreePool (Drv);
    return Status;
  }

  DEBUG ((DEBUG_INFO,
          "ErgmacSnp: Driver loaded. Handle=0x%p  Base=0x%08x\n",
          Handle, (UINT32) ERGMAC_BASE));
  return EFI_SUCCESS;
}
