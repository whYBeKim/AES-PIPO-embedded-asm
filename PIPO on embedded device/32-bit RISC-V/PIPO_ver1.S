
/*
 * PIPO-64/128 encryption for RV32I, one 64-bit block (GNU as, preprocessed .S).
 * PIPO_ver1.S vs PIPO_ver2.S: ver1 encrypts one block with one state byte
 * per register; ver2 encrypts four blocks, one per byte lane.
 *
 * void enc_round(u8 *text, const u8 *key);   a0 = text, a1 = key
 *   text: 8 bytes, big-endian (text[0] = most significant byte), encrypted
 *         in place.
 *   key : 16 bytes = four little-endian 32-bit words {K1, K0, K3, K2}, where
 *         K0 is the least significant word of the 128-bit key (MASTER_KEY[0]
 *         of the reference code). For the reference test vector:
 *         {0x7E1D20AD, 0x2E152297, 0x6DC416DD, 0x779428D2}.
 *   Round keys are formed on the fly: even rounds use a4:a5 (low 64-bit
 *   half), odd rounds a6:a7 (high half); the round number s11 is XORed into
 *   the lowest state byte.
 *
 * Registers: follows the RISC-V calling convention: s2-s11 (callee-saved)
 *   are stored in a 48-byte stack frame and restored before returning.
 *   Also uses t-registers and a4-a7.
 *   Only RV32I instructions are used.
 * State: s2..s9 = PT0..PT7 = X[0]..X[7], X[0] = least significant byte.
 *   Bits above bit 7 may hold garbage: pbox masks PT1..PT7 to 8 bits before
 *   rotating and SB stores only the low byte.
 */
.text

// AddRoundKey: bytes 0..3 of MK0 go to PT4..PT7, bytes 0..3 of MK1 (with
// RCON XORed into byte 0) to PT0..PT3. The AND into TMP2 is not used here.
//KEY ADD
.macro AddRoundKey PT0, PT1, PT2, PT3, PT4, PT5, PT6, PT7, TMP0, TMP1, TMP2, MK0, MK1, RCON, SHT, MSK

    add  \TMP0, \MK0, zero
    and  \TMP2, \TMP0, \MSK
    xor  \PT4, \PT4, \TMP0

    srl \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT5, \PT5, \TMP0

    srl \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT6, \PT6, \TMP0

    srl \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT7, \PT7, \TMP0

    add  \TMP0, \MK1, zero
    and  \TMP2, \TMP0, \MSK
    xor  \TMP0, \TMP0, \RCON //+RCON
    xor  \PT0, \PT0, \TMP0

    srl \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT1, \PT1, \TMP0

    srl \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT2, \PT2, \TMP0

    srl  \TMP0, \TMP0, \SHT
    and  \TMP2, \TMP0, \MSK
    xor  \PT3, \PT3, \TMP0
.endm

// S-layer, bitsliced: one 8-bit PIPO S-box per bit position of PT0..PT7
// (PT7 = MSB of each S-box input), same sequence as the reference code.
//SLAYER
.macro sbox PT0, PT1, PT2, PT3, PT4, PT5, PT6, PT7, TMP0, TMP1, TMP2, TMP3, MSK, SHT
//S5_1
    and \TMP0, \PT7, \PT6 //X[5] ^= (X[7] & X[6]);
    xor \PT5, \PT5, \TMP0
    and \TMP0, \PT3, \PT5 //X[4] ^= (X[3] & X[5]);
    xor \PT4, \PT4, \TMP0
    xor \PT7, \PT7, \PT4 //X[7] ^= X[4];
    xor \PT6, \PT6, \PT3 //X[6] ^= X[3];
    or  \TMP0, \PT4, \PT5 //X[3] ^= (X[4] | X[5]);
    xor \PT3, \PT3, \TMP0
    xor \PT5, \PT5, \PT7 //X[5] ^= X[7];
    and \TMP0, \PT5, \PT6 //X[4] ^= (X[5] & X[6]);
    xor \PT4, \PT4, \TMP0
//S3
    and \TMP0, \PT1, \PT0 //X[2] ^= X[1] & X[0];
    xor \PT2, \PT2, \TMP0
    or  \TMP0, \PT2, \PT1 //X[0] ^= X[2] | X[1];
    xor \PT0, \PT0, \TMP0
    or  \TMP0, \PT2, \PT0 //X[1] ^= X[2] | X[0];
    xor \PT1, \PT1, \TMP0

    xor \TMP0, \TMP0, \TMP0 //X[2] = ~X[2];
    xor \TMP0, \TMP0, \MSK
    sll \TMP0, \TMP0, \SHT
    xor \TMP0, \TMP0, \MSK
    sll \TMP0, \TMP0, \SHT
    xor \TMP0, \TMP0, \MSK
    sll \TMP0, \TMP0, \SHT
    xor \TMP0, \TMP0, \MSK
    xor \PT2, \PT2, \TMP0

//Extend XOR
    xor \PT7, \PT7, \PT1 // X[7] ^= X[1];
    xor \PT3, \PT3, \PT2 // X[3] ^= X[2];
    xor \PT4, \PT4, \PT0 // X[4] ^= X[0];
//S5_2
    add \TMP0, \PT7, zero //T[0] = X[7];
    add \TMP1, \PT3, zero //T[1] = X[3];
    add \TMP2, \PT4, zero //T[2] = X[4];

    and \TMP3, \TMP0, \PT5 //X[6] ^= (T[0] & X[5]);
    xor \PT6, \PT6, \TMP3
    xor \TMP0, \TMP0, \PT6 //    T[0] ^= X[6];
    or  \TMP3, \TMP2, \TMP1  // X[6] ^= (T[2] | T[1]);
    xor \PT6, \PT6, \TMP3
    xor \TMP1, \TMP1, \PT5 // T[1] ^= X[5];
    or  \TMP3, \PT6, \TMP2 // X[5] ^= (X[6] | T[2]);
    xor \PT5, \PT5, \TMP3
    and \TMP3, \TMP1, \TMP0 // T[2] ^= (T[1] & T[0]);
    xor \TMP2, \TMP2, \TMP3

//Truncate XOR and bit change
    xor \PT2, \PT2, \TMP0
    xor \TMP0, \PT1, \TMP2
    xor \PT1, \PT0, \TMP1
    add \PT0, \PT7, zero
    add \PT7, \TMP0, zero
    add \TMP1, \PT3, zero
    add \PT3, \PT6, zero
    add \PT6, \TMP1, zero
    add \TMP2, \PT4, zero
    add \PT4, \PT5, zero
    add \PT5, \TMP2, zero
.endm

// R-layer: rotate PTi left by (0,7,4,3,6,5,1,2)[i] within its low byte.
//PLAYER
.macro pbox PT0, PT1, PT2, PT3, PT4, PT5, PT6, PT7, TMP0, TMP1, TMP2, NOT

    and \PT1, \PT1, \NOT
    and \TMP1, \PT1, 0x01
    slli \TMP1, \TMP1, 7
    and \TMP2, \PT1, 0xFE
    srli \TMP2, \TMP2, 1
    or \PT1, \TMP1, \TMP2

    and \PT2, \PT2, \NOT
    and \TMP1, \PT2, 0x0F
    slli \TMP1, \TMP1, 4
    and \TMP2, \PT2, 0xF0
    srli \TMP2, \TMP2, 4
    or \PT2, \TMP1, \TMP2

    and \PT3, \PT3, \NOT
    and \TMP1, \PT3, 0x1F
    slli \TMP1, \TMP1, 3
    and \TMP2, \PT3, 0xE0
    srli \TMP2, \TMP2, 5
    or \PT3, \TMP1, \TMP2

    and \PT4, \PT4, \NOT
    and \TMP1, \PT4, 0x03
    slli \TMP1, \TMP1, 6
    and \TMP2, \PT4, 0xFC
    srli \TMP2, \TMP2, 2
    or \PT4, \TMP1, \TMP2

    and \PT5, \PT5, \NOT
    and \TMP1, \PT5, 0x07
    slli \TMP1, \TMP1, 5
    and \TMP2, \PT5, 0xF8
    srli \TMP2, \TMP2, 3
    or \PT5, \TMP1, \TMP2

    and \PT6, \PT6, \NOT
    and \TMP1, \PT6, 0x7F
    slli \TMP1, \TMP1, 1
    and \TMP2, \PT6, 0x80
    srli \TMP2, \TMP2, 7
    or \PT6, \TMP1, \TMP2

    and \PT7, \PT7, \NOT
    and \TMP1, \PT7, 0x3F
    slli \TMP1, \TMP1, 2
    and \TMP2, \PT7, 0xC0
    srli \TMP2, \TMP2, 6
    or \PT7, \TMP1, \TMP2

.endm

// The two macros below are not used in this file.
//SHIFT TEXT
.macro PT0, PT1, PT2, PT3, PT4, PT5, PT6, PT7, TMP
    sll \PT0, \PT0, \TMP
    sll \PT1, \PT1, \TMP
    sll \PT2, \PT2, \TMP
    sll \PT3, \PT3, \TMP
    sll \PT4, \PT4, \TMP
    sll \PT5, \PT5, \TMP
    sll \PT6, \PT6, \TMP
    sll \PT7, \PT7, \TMP
.endm

.macro shftR PT0, PT1, PT2, PT3, PT4, PT5, PT6, PT7, TMP
    srl \PT0, \PT0, \TMP
    srl \PT1, \PT1, \TMP
    srl \PT2, \PT2, \TMP
    srl \PT3, \PT3, \TMP
    srl \PT4, \PT4, \TMP
    srl \PT5, \PT5, \TMP
    srl \PT6, \PT6, \TMP
    srl \PT7, \PT7, \TMP
.endm

///////////////////////////////////////////////

/*REGISTER USING*/
// FUNCTION ARGUMENT : a0(PLAINTEXT) , a1(MASTERKEY)
// MASTER KEY : a4, a5, a6, a7
// PT : s2-s9
// TEMP : t3, t4, t5, t6
// RCON(ROUND#) : s11
// +1(0x01) : s10, SHIFT(0x08) : t0, 1BYTE MASKING(0xFF) : t1

.globl enc_round
.type enc_round, %function

.align 2

enc_round:

//SAVE: s2-s11 are callee-saved (RISC-V calling convention); 48 bytes keeps sp 16-byte aligned
    addi sp, sp, -48
    sw s2, 0(sp)
    sw s3, 4(sp)
    sw s4, 8(sp)
    sw s5, 12(sp)
    sw s6, 16(sp)
    sw s7, 20(sp)
    sw s8, 24(sp)
    sw s9, 28(sp)
    sw s10, 32(sp)
    sw s11, 36(sp)

//SETTING
    li s10, 0x01 //for roundnum(+1)
    li t0, 0x08 //shift tmp
    li t1, 0xff //masking
    xor s11, s11, s11 //round_tmp(s11 = 0)

// text[0..3] -> PT7..PT4, text[4..7] -> PT3..PT0 (big-endian block).
//LOAD DATA
    lw t3, 0(a0) //PT1
    lw t4, 4(a0)
    and s9, t3, t1
    srl t3, t3, t0
    and s8, t3, t1
    srl t3, t3, t0
    and s7, t3, t1
    srl t3, t3, t0
    and s6, t3, t1
    srl t3, t3, t0
    and s5, t4, t1
    srl t4, t4, t0
    and s4, t4, t1
    srl t4, t4, t0
    and s3, t4, t1
    srl t4, t4, t0
    and s2, t4, t1
    srl t4, t4, t0
//END DATA LOAD

// a4:a5 = key bytes 0..7 (low half, even rounds), a6:a7 = key bytes 8..15
// (high half, odd rounds); layout in the header comment.
//LOAD MASTERKEY
    lw a4, (a1)
    lw a5, 4(a1)
    lw a6, 8(a1)
    lw a7, 12(a1)

//KEY ADD
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

//ROUND

    //0
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //1
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //2
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //3
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //4
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //5
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //6
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //7
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //8
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //9
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //10
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1

    //11
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a4, a5, s11, t0, t1

    //12
    add s11, s11, s10
    sbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t6, t1, t0
    pbox s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, t1
    AddRoundKey s2, s3, s4, s5, s6, s7, s8, s9, t3, t4, t5, a6, a7, s11, t0, t1
//ROUND END

//STORE DATA
    sb s9, (a0) //CT1
    sb s8, 1(a0)
    sb s7, 2(a0)
    sb s6, 3(a0)
    sb s5, 4(a0)
    sb s4, 5(a0)
    sb s3, 6(a0)
    sb s2, 7(a0)
//END STORE DATA

/**************Round END****************/
//RESTORE s2-s11
    lw s2, 0(sp)
    lw s3, 4(sp)
    lw s4, 8(sp)
    lw s5, 12(sp)
    lw s6, 16(sp)
    lw s7, 20(sp)
    lw s8, 24(sp)
    lw s9, 28(sp)
    lw s10, 32(sp)
    lw s11, 36(sp)
    addi sp, sp, 48
    ret

///////////////////////////////////////////////



