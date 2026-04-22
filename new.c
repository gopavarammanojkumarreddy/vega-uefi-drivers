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

    RX path:   Poll RX_STS_FIFO_STS[11] == 0 (status FIFO not empty)
                 ← MUST use STATUS FIFO as gate, not LEN FIFO.
                   Using LEN FIFO causes the three FIFOs to desync: data and
                   length entries can arrive before the status entry is written,
                   so the status read returns a stale/garbage value (0x22007FFC)
                   with ADDR_ERR/LEN_ERR set and BIT31 (VALID) clear.
               Read frame length  from RX_LENGTH_FIFO
               Read (len+3)/4 words from RX_DATA_FIFO
               Read reception status from RX_STATUS_FIFO, check bit 31 (Valid).

  Key fixes vs. previous version
  ───────────────────────────────
  1. ErgmacSnpReceive(): Use RX_STS_FIFO_STS (not RX_LEN_FIFO_STS) as the
     availability poll.  The status entry is written last by the hardware;
     gating on it guarantees all three FIFOs hold a complete, matched entry.

  2. ErgmacSnpReceive(): Always drain the RX_STATUS_FIFO entry even when
     returning EFI_BUFFER_TOO_SMALL.  Leaving it unread permanently de-syncs
     the three FIFOs from that point on.

  3. ErgmacSnpGetStatus(): Wait for at least one TX status FIFO entry before
     returning a buffer pointer to the caller.  The ERGMAC is FIFO-based, not
     DMA-descriptor-based, so the frame bytes leave the caller's buffer the
     moment Transmit() writes them into the TX DATA FIFO.  However, MNP frees
     (or reuses) the buffer the instant GetStatus() hands it back, so returning
     it before the hardware has consumed the length trigger is safe for memory
     but causes confusing "frame still in FIFO" races.  Waiting for the status
     entry is the clearest correctness signal.

  4. Single-frame TX gate (ERGMAC_TX_MAX_INFLIGHT = 1):  Until multi-frame
     pipelining is confirmed to work, only one TX frame is allowed in the
     hardware FIFO at a time.  MNP retries Transmit() very quickly, so this
     does not materially impact throughput for ICMP ping.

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
  Flush any stale entries from ALL three RX FIFOs.
  Called during hardware init to ensure the RX data/length/status FIFOs
  start in a clean, synchronised state.
**/
STATIC VOID
ErgmacHwDrainRxFifos (VOID)
{
  UINTN  FrameLen;
  UINTN  WordCount;
  UINTN  Idx;
  UINTN  SafetyCount = 0;                          // ADD THIS

  while (((ERGMAC_RX_STS_FIFO_STS & ERGMAC_RX_STS_FIFO_EMPTY) == 0)
         && (SafetyCount++ < 1024)) {              // ADD guard
    FrameLen  = (UINTN) ERGMAC_RX_LENGTH_FIFO;
    WordCount = (FrameLen + 3) >> 2;
    if (WordCount > (ERGMAC_MAX_PKT_SIZE / 4)) {   // ADD sanity check
      (VOID) ERGMAC_RX_STATUS_FIFO;
      break;
    }
    for (Idx = 0; Idx < WordCount; Idx++) {
      (VOID) ERGMAC_RX_DATA_FIFO;
    }
    (VOID) ERGMAC_RX_STATUS_FIFO;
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

  // Keep PROMISC set during bring-up so MAC address filter byte-order issues
  // do not mask receive traffic.  Remove once MAC address encoding is confirmed.
 // Cfg |= ERGMAC_CFG_PROMISC;

  ERGMAC_CONFIG_REG = Cfg;

  // ── Step 4: drain stale FIFOs, let PHY settle ────────────────────────────
  ErgmacHwDrainTxStatusFifo ();
  ErgmacHwDrainRxFifos ();
  MicroSecondDelay (1000);       // 1 ms – PHY link negotiation margin

  DEBUG ((DEBUG_INFO,
          "ErgmacSnp: HW initialised. CFG=0x%08x MAC=%02x:%02x:%02x:%02x:%02x:%02x\n",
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
    // IPv6 multicast: 33:33:xx:xx:xx:xx where xx = last 4 bytes of IPv6 addr.
    MAC->Addr[0] = 0x33;
    MAC->Addr[1] = 0x33;
    MAC->Addr[2] = IP->v6.Addr[12];
    MAC->Addr[3] = IP->v6.Addr[13];
    MAC->Addr[4] = IP->v6.Addr[14];
    MAC->Addr[5] = IP->v6.Addr[15];
  } else {
    // IPv4 multicast: 01:00:5E:0x:xx:xx where 0x = bits [22:16] of group addr.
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
//  SNP: NvData  –  No non-volatile storage on ERGMAC.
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
//  the TX Status FIFO.  We wait for that status entry before returning the
//  buffer pointer — this is the clean TX-complete signal and prevents us
//  from returning buffers faster than the single-frame gate in Transmit()
//  expects.
//
//  FIX: Previously GetStatus() drained status entries and then returned buffer
//  pointers unconditionally (not gated on status).  With the single-frame
//  in-flight gate (TxPendingCount <= 1), this caused MNP to immediately
//  reissue Transmit() before the hardware had finished, leading to FIFO
//  corruption on fast links.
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

  if (TxBuf != NULL) {
    *TxBuf = NULL;

    if (Drv->TxPendingCount > 0) {
      //
      // Wait for the TX Status FIFO to report completion for the oldest
      // in-flight frame.  Bit 10 of TX_STS_FIFO_STS == 0 means an entry
      // is present.
      //
      // We poll but do NOT spin indefinitely — if no status arrives this
      // call, return NULL and let MNP retry (it polls GetStatus() in a
      // tight loop anyway).
      //
      if ((ERGMAC_TX_STS_FIFO_STS & ERGMAC_TX_STS_FIFO_EMPTY) == 0) {
        // A status entry is available: read and check it.
        TxSts = ERGMAC_TX_STATUS_FIFO;
        if ((TxSts & ERGMAC_TXSTS_DONE) == 0) {
          DEBUG ((DEBUG_WARN,
                  "ErgmacSnp: TX HW error – sts=0x%08x "
                  "(Abort=%d Late=%d ExcCol=%d Short=%d Long=%d Underrun=%d)\n",
                  TxSts,
                  !!(TxSts & ERGMAC_TXSTS_ABORT),
                  !!(TxSts & ERGMAC_TXSTS_LATE_COL),
                  !!(TxSts & ERGMAC_TXSTS_EXC_COL),
                  !!(TxSts & ERGMAC_TXSTS_TOO_SHORT),
                  !!(TxSts & ERGMAC_TXSTS_TOO_LONG),
                  !!(TxSts & ERGMAC_TXSTS_UNDERRUN)));
        }

        // Return the oldest pending buffer regardless of the error bits:
        // the frame data was already copied into the hardware FIFO by
        // Transmit(), so the caller's memory is free either way.
        *TxBuf = Drv->TxPendingBuf[Drv->TxTail];
        Drv->TxPendingBuf[Drv->TxTail] = NULL;
        Drv->TxTail         = (Drv->TxTail + 1) % ERGMAC_TX_QUEUE_DEPTH;
        Drv->TxPendingCount--;
        DEBUG ((DEBUG_VERBOSE,
                "ErgmacSnp: GetStatus() reclaimed TxBuf=0x%p  Pending=%lu\n",
                *TxBuf, (UINT64)Drv->TxPendingCount));
      }
      // else: status not yet available; return *TxBuf = NULL, MNP retries.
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
//
//  Single-frame gate
//  ─────────────────
//  ERGMAC_TX_MAX_INFLIGHT = 1 limits the number of frames simultaneously
//  queued in the hardware FIFO to one.  This is the safest starting point:
//  it eliminates any possibility of TX DATA FIFO overflow when the upper
//  layer calls Transmit() faster than the PHY can drain frames.
//  Once ping works end-to-end, increase to ERGMAC_TX_QUEUE_DEPTH.
// ═══════════════════════════════════════════════════════════════════════════

//
// Set to 1 for safe single-frame operation.  Increase to ERGMAC_TX_QUEUE_DEPTH
// once basic connectivity is confirmed.
//
#define ERGMAC_TX_MAX_INFLIGHT  2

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

  // ── Single-frame in-flight gate ───────────────────────────────────────────
  // Only allow ERGMAC_TX_MAX_INFLIGHT frames in the hardware FIFO at once.
  // MNP retries Transmit() → GetStatus() in a tight loop, so this is safe.
  if (Drv->TxPendingCount >= ERGMAC_TX_MAX_INFLIGHT) {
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
  // This write moves the frame from the TX DATA FIFO to the wire.
  // Do not poll TX_LEN_FIFO here; doing so stalls the event loop and
  // prevents Receive() from consuming ARP replies in time.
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
//    1. Poll RX_STS_FIFO_STS[11] → 0 means a frame's status entry is ready.
//       *** USE STATUS FIFO AS THE AVAILABILITY GATE — NOT THE LENGTH FIFO ***
//       The hardware writes the status entry LAST for each received frame.
//       Gating on RX_LEN_FIFO_STS (as the previous code did) caused the
//       driver to read the length and data FIFOs before the status entry was
//       written, so the subsequent RX_STATUS_FIFO read returned a stale entry
//       from a PREVIOUS frame (or garbage: 0x22007FFC).  This produced the
//       continuous "RX frame invalid" log messages and discarded every frame.
//    2. Read byte length from RX_LENGTH_FIFO (0xEC).
//    3. Read (length+3)/4 words from RX_DATA_FIFO (0xF0).
//    4. Read reception status from RX_STATUS_FIFO (0xE8).
//       Bit 31 (VALID) = 1 → frame is good.  If 0, discard and retry.
//
//  The three FIFOs (Data, Length, Status) always advance together per frame.
//  ALWAYS read (and discard if necessary) the status entry — even on error
//  paths such as EFI_BUFFER_TOO_SMALL — to keep all three FIFOs in sync.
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
  UINT32          RxSts;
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

  // ── Step 1: Poll RX STATUS FIFO for a complete frame ─────────────────────
  //
  // KEY FIX: Gate on RX_STS_FIFO_STS (bit 11 = 1 means EMPTY), NOT on
  // RX_LEN_FIFO_STS.  The status entry is written LAST by the ERGMAC hardware
  // after the data and length FIFOs have been filled.  When the status FIFO
  // has an entry, all three FIFOs are guaranteed to hold matching data for
  // the same frame.  Reading length before status was ready caused the status
  // read (step 4) to return a stale or garbled value — the source of the
  // constant 0x22007FFC invalid-frame messages.
  //
  if ((ERGMAC_RX_STS_FIFO_STS & ERGMAC_RX_STS_FIFO_EMPTY) != 0) {
    // No complete frame available yet.
    return EFI_NOT_READY;
  }

  // ── Step 2: Read frame length ─────────────────────────────────────────────
  FrameLen = (UINTN) ERGMAC_RX_LENGTH_FIFO;

  DEBUG ((DEBUG_INFO, "ErgmacSnp: RX frame available, len=%lu\n",
          (UINT64) FrameLen));

  if (FrameLen == 0 || FrameLen > ERGMAC_MAX_PKT_SIZE) {
    // Bogus length: drain both the (empty/garbage) data words and the status
    // entry so the FIFOs stay synchronised.
    if (FrameLen > 0 && FrameLen <= 16384) {
      WordCount = (FrameLen + 3) >> 2;
      for (Idx = 0; Idx < WordCount; Idx++) {
        (VOID) ERGMAC_RX_DATA_FIFO;
      }
    }
    (VOID) ERGMAC_RX_STATUS_FIFO;   // always consume status entry
    DEBUG ((DEBUG_WARN, "ErgmacSnp: RX bogus length %lu – discarding\n",
            (UINT64) FrameLen));
    return EFI_NOT_READY;
  }

  // ── Step 3: Size check ────────────────────────────────────────────────────
  if (*BufferSize < FrameLen) {
    // Drain data FIFO to keep it consistent.
    WordCount = (FrameLen + 3) >> 2;
    for (Idx = 0; Idx < WordCount; Idx++) {
      (VOID) ERGMAC_RX_DATA_FIFO;
    }
    // FIX: MUST also drain the status entry here — the previous code omitted
    // this, so every frame after a BUFFER_TOO_SMALL error was mis-matched to
    // the wrong status entry.
    (VOID) ERGMAC_RX_STATUS_FIFO;
    *BufferSize = FrameLen;
    return EFI_BUFFER_TOO_SMALL;
  }

  // ── Step 4: Read frame data ───────────────────────────────────────────────
  WordPtr   = (UINT32 *) Buffer;
  WordCount = (FrameLen + 3) >> 2;
  for (Idx = 0; Idx < WordCount; Idx++) {
    WordPtr[Idx] = ERGMAC_RX_DATA_FIFO;
  }

  // ── Step 5: Consume matching RX Status FIFO entry ─────────────────────────
  // Because we now gate on the status FIFO being non-empty (step 1),
  // this read is guaranteed to return the status for the frame we just read.
  RxSts = ERGMAC_RX_STATUS_FIFO;
  if ((RxSts & ERGMAC_RXSTS_VALID) == 0) {
    // Status indicates an error.  The frame data has already been consumed
    // from the FIFO, so there is nothing to drain.  Report and discard.
    DEBUG ((DEBUG_WARN,
            "ErgmacSnp: RX frame invalid (sts=0x%08x) - discarding\n", RxSts));
    *BufferSize = 0;
    return EFI_NOT_READY;
  }

  // ── Step 6: Parse Ethernet header ────────────────────────────────────────
  Frame = (UINT8 *) Buffer;


  // Discard hardware-generated padding/error frames with all-zero addresses.
// These pass the VALID bit in promiscuous mode but are not real frames.
if ((Frame[0] | Frame[1] | Frame[2] | Frame[3] | Frame[4] | Frame[5]) == 0) {
  *BufferSize = 0;
  return EFI_NOT_READY;
}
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
  Drv->SnpMode.MultipleTxSupported   = TRUE;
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
