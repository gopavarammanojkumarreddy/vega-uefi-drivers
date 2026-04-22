/** @file
  ErgmacSnpDxe.h  –  Private header for the ERGMAC Simple Network Protocol driver.

  This driver exposes EFI_SIMPLE_NETWORK_PROTOCOL over the C-DAC ERGMAC IP Core,
  a FIFO-based Gigabit Ethernet MAC present in the Vega SoC.
  It sits at the bottom of the EDK2 network stack and lets MNP, TCP/IP, PXE, etc.
  use the hardware without knowing any ERGMAC-specific details.

  Register details: ERGMAC User Guide, C-DAC, July 2018.
**/

#ifndef _ERGMAC_SNP_DXE_H_
#define _ERGMAC_SNP_DXE_H_

// ── EDK2 standard includes ─────────────────────────────────────────────────
#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/DebugLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/TimerLib.h>
#include <Library/NetLib.h>
#include <Library/DevicePathLib.h>
#include <Protocol/SimpleNetwork.h>
#include <Protocol/DevicePath.h>

// ── Hardware register map ───────────────────────────────────────────────────
#include "GmacRegs.h"

// ── Driver constants ────────────────────────────────────────────────────────

/** Four-byte magic used to validate the ERGMAC_DRIVER back-pointer. */
#define ERGMAC_SNP_SIGNATURE      SIGNATURE_32 ('E','R','G','M')

/**
  Depth of the circular TX-pending-buffer ring.
  The MNP layer calls Transmit() then polls GetStatus() for completions.
  A depth of 16 is more than enough; Ethernet hardware typically queues 1–4.
**/
#define ERGMAC_TX_QUEUE_DEPTH     16

/** Maximum RX frame buffer (Ethernet MTU + 14-byte header + 4-byte FCS). */
#define ERGMAC_MAX_PKT_SIZE       1518

/** Maximum number of multicast filters supported by ERGMAC CAM (see UG §3.1.3). */
#define ERGMAC_MAX_MCAST_FILTER   16

/** Timeout (µs) waiting for a TX status entry to appear after writing length. */
#define ERGMAC_TX_STATUS_TIMEOUT_US  500000   /* 500 ms */

/** Timeout (µs) waiting for MDIO access to complete. */
#define ERGMAC_MDIO_TIMEOUT_US       100000   /* 100 ms */

// ── Device path ─────────────────────────────────────────────────────────────

/**
  Minimal memory-mapped device path placed on the SNP handle.
  The handle itself is created fresh; we own it entirely.
**/
#pragma pack(1)
typedef struct {
  MEMMAP_DEVICE_PATH          MemMap;
  EFI_DEVICE_PATH_PROTOCOL    End;
} ERGMAC_DEVICE_PATH;
#pragma pack()

// ── Private driver structure ─────────────────────────────────────────────────

/**
  ERGMAC_DRIVER – the one-and-only private context for the whole driver.

  Allocated once in the entry point.  The SNP protocol pointer stored on the
  UEFI handle always points to the Snp field; use ERGMAC_DRIVER_FROM_SNP() to
  recover the outer structure.
**/
typedef struct {
  UINT32                        Signature;      ///< ERGMAC_SNP_SIGNATURE

  // ── Published protocols ──────────────────────────────────────────────────
  EFI_SIMPLE_NETWORK_PROTOCOL   Snp;
  EFI_SIMPLE_NETWORK_MODE       SnpMode;
  ERGMAC_DEVICE_PATH            DevicePath;

  // ── TX pending-buffer ring ───────────────────────────────────────────────
  // Transmit() enqueues the caller's buffer pointer; GetStatus() dequeues and
  // returns it once hardware reports the frame gone.
  VOID                         *TxPendingBuf[ERGMAC_TX_QUEUE_DEPTH];
  UINTN                         TxHead;         ///< next write slot
  UINTN                         TxTail;         ///< next read slot (GetStatus)
  UINTN                         TxPendingCount; ///< entries in use

  // ── Saved receive-filter state ───────────────────────────────────────────
  // Mirrors the CONFIG_REG filter bits so ReceiveFilters() can do
  // read-modify-write without disturbing speed/duplex/IFG etc.
  UINT32                        CurrentFilterBits;

} ERGMAC_DRIVER;

/**
  Recover the ERGMAC_DRIVER context from the embedded SNP pointer.
  CR() is the EDK2 macro for container_of().
**/
#define ERGMAC_DRIVER_FROM_SNP(a)  \
    CR ((a), ERGMAC_DRIVER, Snp, ERGMAC_SNP_SIGNATURE)

// ── Default MAC address (used if none programmed in hardware) ───────────────
// Change this to match your board's factory MAC or read it from an EEPROM/fuse.
#define ERGMAC_DEFAULT_MAC  { 0x00, 0xA0, 0x22, 0x01, 0x01, 0x8C }

// ── SNP function prototypes (implementations in ErgmacSnpDxe.c) ─────────────

EFI_STATUS EFIAPI ErgmacSnpStart (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This
  );

EFI_STATUS EFIAPI ErgmacSnpStop (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This
  );

EFI_STATUS EFIAPI ErgmacSnpInitialize (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN UINTN                          ExtraRxBufferSize  OPTIONAL,
  IN UINTN                          ExtraTxBufferSize  OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpReset (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN BOOLEAN                        ExtendedVerification
  );

EFI_STATUS EFIAPI ErgmacSnpShutdown (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This
  );

EFI_STATUS EFIAPI ErgmacSnpReceiveFilters (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN UINT32                         Enable,
  IN UINT32                         Disable,
  IN BOOLEAN                        ResetMcastFilter,
  IN UINTN                          McastFilterCnt   OPTIONAL,
  IN EFI_MAC_ADDRESS               *McastFilter      OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpStationAddress (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN BOOLEAN                        Reset,
  IN EFI_MAC_ADDRESS               *New             OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpStatistics (
  IN     EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN     BOOLEAN                        Reset,
  IN OUT UINTN                         *StatisticsSize   OPTIONAL,
     OUT EFI_NETWORK_STATISTICS        *StatisticsTable  OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpMcastIpToMac (
  IN  EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  IN  BOOLEAN                       IPv6,
  IN  EFI_IP_ADDRESS               *IP,
  OUT EFI_MAC_ADDRESS              *MAC
  );

EFI_STATUS EFIAPI ErgmacSnpNvData (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN BOOLEAN                        ReadWrite,
  IN UINTN                          Offset,
  IN UINTN                          BufferSize,
  IN OUT VOID                      *Buffer
  );

EFI_STATUS EFIAPI ErgmacSnpGetStatus (
  IN  EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  OUT UINT32                       *InterruptStatus  OPTIONAL,
  OUT VOID                        **TxBuf            OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpTransmit (
  IN EFI_SIMPLE_NETWORK_PROTOCOL   *This,
  IN UINTN                          HeaderSize,
  IN UINTN                          BufferSize,
  IN VOID                          *Buffer,
  IN EFI_MAC_ADDRESS               *SrcAddr    OPTIONAL,
  IN EFI_MAC_ADDRESS               *DstAddr    OPTIONAL,
  IN UINT16                        *Protocol   OPTIONAL
  );

EFI_STATUS EFIAPI ErgmacSnpReceive (
  IN     EFI_SIMPLE_NETWORK_PROTOCOL  *This,
  OUT    UINTN                        *HeaderSize  OPTIONAL,
  IN OUT UINTN                        *BufferSize,
     OUT VOID                         *Buffer,
     OUT EFI_MAC_ADDRESS              *SrcAddr     OPTIONAL,
     OUT EFI_MAC_ADDRESS              *DstAddr     OPTIONAL,
     OUT UINT16                       *Protocol    OPTIONAL
  );

#endif // _ERGMAC_SNP_DXE_H_