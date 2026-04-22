/** @file
  GmacRegs.h - ERGMAC IP Core Register Definitions
  Based on ERGMAC User Guide, C-DAC, July 2018.

  All registers accessed as 32-bit memory-mapped I/O at
  base address ERGMAC_BASE (0x20030000).
**/

#ifndef GMAC_REGS_H
#define GMAC_REGS_H

// ============================================================
//  Base Address
// ============================================================
#define ERGMAC_BASE               0x20030000UL

// ============================================================
//  Helper macro: memory-mapped 32-bit register access
// ============================================================
#define ERGMAC_REG(Offset)        (*(volatile UINT32 *)(ERGMAC_BASE + (Offset)))

// ============================================================
//  Core Data / Length / Status FIFOs   (Section 4.1.1)
// ============================================================
#define ERGMAC_TX_DATA_FIFO       ERGMAC_REG(0xFC)  /* W  - TX frame data (32-bit words)   */
#define ERGMAC_TX_LENGTH_FIFO     ERGMAC_REG(0xF8)  /* W  - TX frame length in bytes        */
#define ERGMAC_TX_STATUS_FIFO     ERGMAC_REG(0xF4)  /* R  - TX completion status            */
#define ERGMAC_RX_DATA_FIFO       ERGMAC_REG(0xF0)  /* R  - RX frame data (32-bit words)    */
#define ERGMAC_RX_LENGTH_FIFO     ERGMAC_REG(0xEC)  /* R  - RX frame length in bytes        */
#define ERGMAC_RX_STATUS_FIFO     ERGMAC_REG(0xE8)  /* R  - RX frame reception status       */

// ============================================================
//  Configuration / Address Registers
// ============================================================
#define ERGMAC_CONFIG_REG         ERGMAC_REG(0xE4)  /* R/W - GMAC Configuration             */
#define ERGMAC_ADDR_HIGH_REG      ERGMAC_REG(0xE0)  /* R/W - MAC address bytes [3:0]        */
#define ERGMAC_ADDR_LOW_REG       ERGMAC_REG(0xDC)  /* R/W - MAC address bytes [5:4]        */
#define ERGMAC_FLOW_CTRL_REG      ERGMAC_REG(0xD8)  /* R/W - Flow Control Configuration     */

// ============================================================
//  Source Address Filter
// ============================================================
#define ERGMAC_SA_FILT_HIGH_REG   ERGMAC_REG(0xC8)  /* R/W - Source filter high 4 bytes     */
#define ERGMAC_SA_FILT_LOW_REG    ERGMAC_REG(0xC4)  /* R/W - Source filter low 2 bytes      */

// ============================================================
//  MDIO Management Interface  (Section 4.8 – 4.10)
// ============================================================
#define ERGMAC_MDIO_OP_REG        ERGMAC_REG(0xC0)  /* R/W - MDIO Operation register        */
#define ERGMAC_MDIO_WR_DATA_REG   ERGMAC_REG(0xBC)  /* R/W - MDIO Write Data                */
#define ERGMAC_MDIO_RD_DATA_REG   ERGMAC_REG(0xB8)  /* R   - MDIO Read Data                 */



// TX Data FIFO Status register bits  (Section 4.13)
#define ERGMAC_TX_DATA_FIFO_FULL  BIT10   /* 1 = Data FIFO is full  */

// TX Length FIFO Status register bits  (Section 4.14)
// #define ERGMAC_TX_LEN_FIFO_FULL   BIT11   /* 1 = Length FIFO is full */

#define ERGMAC_TX_LEN_FIFO_EMPTY  BIT11   /* 1 = Length FIFO empty (HW consumed length) */
// ============================================================
//  FIFO Status Registers  (Section 4.13 – 4.18)
// ============================================================
#define ERGMAC_TX_DATA_FIFO_STS   ERGMAC_REG(0xB4)  /* R  - TX Data FIFO Status             */
#define ERGMAC_TX_LEN_FIFO_STS    ERGMAC_REG(0xB0)  /* R  - TX Length FIFO Status           */
#define ERGMAC_TX_STS_FIFO_STS    ERGMAC_REG(0xAC)  /* R  - TX Status FIFO Status           */
#define ERGMAC_RX_DATA_FIFO_STS   ERGMAC_REG(0xA8)  /* R  - RX Data FIFO Status             */
#define ERGMAC_RX_LEN_FIFO_STS    ERGMAC_REG(0xA4)  /* R  - RX Length FIFO Status           */
#define ERGMAC_RX_STS_FIFO_STS    ERGMAC_REG(0xA0)  /* R  - RX Status FIFO Status           */

// ============================================================
//  Interrupt Registers  (Section 4.11 – 4.12)
// ============================================================
#define ERGMAC_INTR_MASK_REG      ERGMAC_REG(0x08)  /* R/W - Interrupt Mask                 */
#define ERGMAC_INTR_STATUS_REG    ERGMAC_REG(0x04)  /* R/W - Interrupt Status               */

// RX Status FIFO Status Register bits  (Section 4.18)
#define ERGMAC_RX_STS_FIFO_EMPTY  BIT11  /* 1 = Status FIFO is empty */

// ============================================================
//  Statistical Counters  (Section 4.1.2) — read-only
// ============================================================
#define ERGMAC_STAT_TX_OK         ERGMAC_REG(0x9C)  /* Frames transmitted OK                */
#define ERGMAC_STAT_TX_SINGLE_COL ERGMAC_REG(0x98)  /* Single collision TX frames           */
#define ERGMAC_STAT_TX_MULTI_COL  ERGMAC_REG(0x94)  /* Multiple collision TX frames         */
#define ERGMAC_STAT_TX_LATE_COL   ERGMAC_REG(0x90)  /* Late collision TX frames             */
#define ERGMAC_STAT_TX_EXC_COL    ERGMAC_REG(0x8C)  /* Excessive collision TX frames        */
#define ERGMAC_STAT_TX_TOO_SHORT  ERGMAC_REG(0x88)  /* TX aborted: frame too short          */
#define ERGMAC_STAT_TX_TOO_LONG   ERGMAC_REG(0x84)  /* TX aborted: frame too long           */
#define ERGMAC_STAT_TX_UNDERRUN   ERGMAC_REG(0x80)  /* TX aborted: FIFO underrun            */
#define ERGMAC_STAT_TX_PAUSE      ERGMAC_REG(0x7C)  /* Pause frames transmitted             */
#define ERGMAC_STAT_RX_OK         ERGMAC_REG(0x5C)  /* Frames received without error        */
#define ERGMAC_STAT_RX_TYPE       ERGMAC_REG(0x58)  /* Type frames received                 */
#define ERGMAC_STAT_RX_VLAN       ERGMAC_REG(0x54)  /* VLAN frames received                 */
#define ERGMAC_STAT_RX_ADDR_ERR   ERGMAC_REG(0x50)  /* Address check errors                 */
#define ERGMAC_STAT_RX_CRC_ERR    ERGMAC_REG(0x4C)  /* CRC errors                           */
#define ERGMAC_STAT_RX_LEN_ERR    ERGMAC_REG(0x48)  /* Length errors                        */
#define ERGMAC_STAT_RX_MISSED     ERGMAC_REG(0x44)  /* Missed frames (FIFO full)            */
#define ERGMAC_STAT_RX_BURST_ERR  ERGMAC_REG(0x40)  /* Burst errors                         */
#define ERGMAC_STAT_RX_TOO_LONG   ERGMAC_REG(0x34)  /* Received frames too long             */
#define ERGMAC_STAT_RX_TOO_SHORT  ERGMAC_REG(0x30)  /* Received frames too short            */

// ============================================================
//  CONFIG Register Bit Definitions  (Section 4.2)
// ============================================================
#define ERGMAC_CFG_TX_SW_RST      BIT31  /* TX SW Reset (auto-clearing)          */
#define ERGMAC_CFG_TX_ENABLE      BIT30  /* TX Enable                            */
#define ERGMAC_CFG_RX_SW_RST      BIT29  /* RX SW Reset (auto-clearing)          */
#define ERGMAC_CFG_RX_ENABLE      BIT28  /* RX Enable                            */
#define ERGMAC_CFG_HALF_DUPLEX    BIT27  /* 0=Full duplex, 1=Half duplex         */
#define ERGMAC_CFG_PHY_ENABLE     BIT26  /* 0=Reset PHY, 1=Enable PHY            */
#define ERGMAC_CFG_TX_ERR_INS     BIT25  /* TX Error Insertion (auto-clearing)   */
#define ERGMAC_CFG_FRAME_BURST    BIT24  /* Frame Bursting (half-duplex only)    */
#define ERGMAC_CFG_CLIENT_FCS     BIT23  /* Client-supplied FCS mode             */
#define ERGMAC_CFG_JUMBO_EN       BIT22  /* Jumbo Frame Enable (up to 8KB)       */
#define ERGMAC_CFG_VLAN_EN        BIT21  /* VLAN Enable (max 1522 bytes)         */
#define ERGMAC_CFG_RX_ERR_OVR     BIT20  /* RX Error Override mode               */
#define ERGMAC_CFG_SA_FILT        BIT19  /* Source Address Filtering             */
#define ERGMAC_CFG_PROMISC        BIT18  /* Promiscuous Mode                     */
#define ERGMAC_CFG_MULTICAST      BIT17  /* Multicast Address Filtering          */
#define ERGMAC_CFG_BROADCAST      BIT16  /* Accept Broadcast frames              */
#define ERGMAC_CFG_UNICAST        BIT15  /* Accept Unicast frames                */
/* Bits [14:11] = IFG  (default 12, IFG = value * 8 ns)                         */
/* Bits [10:7]  = Collision Limit (default 15)                                   */
#define ERGMAC_CFG_IFG_SHIFT      11
#define ERGMAC_CFG_COL_SHIFT       7
#define ERGMAC_CFG_IFG_DEFAULT    12
#define ERGMAC_CFG_COL_DEFAULT    15

// ============================================================
//  TX Status FIFO Status Register bits  (Section 4.15)
// ============================================================
#define ERGMAC_TX_STS_FIFO_EMPTY  BIT10  /* 1 = Status FIFO is empty             */

// ============================================================
//  RX Length FIFO Status Register bits  (Section 4.17)
// ============================================================
#define ERGMAC_RX_LEN_FIFO_EMPTY  BIT11  /* 1 = Length FIFO is empty             */

// ============================================================
//  TX Completion Status FIFO bit map  (Section 4.19)
// ============================================================
#define ERGMAC_TXSTS_DONE         BIT31  /* Frame transmitted successfully        */
#define ERGMAC_TXSTS_ABORT        BIT30  /* Transmission aborted                  */
#define ERGMAC_TXSTS_LATE_COL     BIT28  /* Late collision                        */
#define ERGMAC_TXSTS_EXC_COL      BIT27  /* Excessive collisions                  */
#define ERGMAC_TXSTS_TOO_SHORT    BIT26  /* Frame too short                       */
#define ERGMAC_TXSTS_TOO_LONG     BIT25  /* Frame too long                        */
#define ERGMAC_TXSTS_UNDERRUN     BIT24  /* FIFO underrun                         */

// ============================================================
//  RX Reception Status FIFO bit map  (Section 4.20)
// ============================================================
#define ERGMAC_RXSTS_VALID        BIT31  /* Frame received without error          */
#define ERGMAC_RXSTS_MISSED       BIT28  /* Frame missed (FIFO full)              */
#define ERGMAC_RXSTS_ADDR_ERR     BIT25  /* MAC address check error               */
#define ERGMAC_RXSTS_FCS_ERR      BIT24  /* FCS/CRC error                         */
#define ERGMAC_RXSTS_LEN_ERR      BIT22  /* Length field mismatch                 */
#define ERGMAC_RXSTS_TOO_SHORT    BIT19  /* Frame shorter than minimum            */
#define ERGMAC_RXSTS_TOO_LONG     BIT18  /* Frame longer than maximum             */

// ============================================================
//  MDIO Operation Register bits  (Section 4.8)
// ============================================================
#define ERGMAC_MDIO_COMPLETE      BIT31  /* 1 = access complete / idle            */
#define ERGMAC_MDIO_PHYAD_SHIFT   26     /* PHY address [30:26]                   */
#define ERGMAC_MDIO_REGAD_SHIFT   21     /* Register address [25:21]              */
#define ERGMAC_MDIO_READ          BIT20  /* Perform read                          */
#define ERGMAC_MDIO_WRITE         BIT19  /* Perform write                         */
#define ERGMAC_MDIO_DIVCOUNT_SHIFT 13   /* Clock divider [18:13], default 40     */
#define ERGMAC_MDIO_EN            BIT0   /* MIIM block enable                     */

// ============================================================
//  Compound config value used for normal operation
//  Full-duplex, standard IFG=12, max 15 collisions,
//  PHY enabled, TX+RX enabled, Unicast+Broadcast accepted.
//  Caller adds filter bits as needed via ReceiveFilters.
// ============================================================
#define ERGMAC_CFG_NORMAL  (                                \
    ERGMAC_CFG_TX_ENABLE                                  | \
    ERGMAC_CFG_RX_ENABLE                                  | \
    ERGMAC_CFG_PHY_ENABLE                                 | \
    ERGMAC_CFG_UNICAST                                    | \
    ERGMAC_CFG_BROADCAST                                  | \
    ((ERGMAC_CFG_IFG_DEFAULT) << ERGMAC_CFG_IFG_SHIFT)   | \
    ((ERGMAC_CFG_COL_DEFAULT) << ERGMAC_CFG_COL_SHIFT)     \
)

// ============================================================
//  MAC Address register encoding  (empirically verified)
//  Given MAC = {B0, B1, B2, B3, B4, B5} :
//    ADDR_HIGH = B3<<24 | B2<<16 | B1<<8 | B0
//    ADDR_LOW  = B5<<8  | B4        (bits [15:0] only)
// ============================================================
/*#define ERGMAC_MAC_HIGH(m)  \
    (((UINT32)(m)[3] << 24) | ((UINT32)(m)[2] << 16) | \
     ((UINT32)(m)[1] <<  8) |  (UINT32)(m)[0])
#define ERGMAC_MAC_LOW(m)   \
    (((UINT32)(m)[4] << 8) | (UINT32)(m)[5])*/

// CORRECT — matches baremetal (big-endian order):
#define ERGMAC_MAC_HIGH(m)  \
    (((UINT32)(m)[0] << 24) | ((UINT32)(m)[1] << 16) | \
     ((UINT32)(m)[2] <<  8) |  (UINT32)(m)[3])
#define ERGMAC_MAC_LOW(m)   \
    (((UINT32)(m)[4] << 8) | (UINT32)(m)[5])

#endif // GMAC_REGS_H