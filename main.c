#include "xil_io.h"
#include "xparameters.h"
#include "xil_printf.h"
#include <sleep.h>
#include <stdint.h>

// ============================================================
//  BASE ADDRESSES (from xparameters.h)
// ============================================================
#define AES_BASEADDR    XPAR_AES_CORE_0_BASEADDR
#define AES_HIGHADDR    XPAR_AES_CORE_0_HIGHADDR

// ============================================================
//  REGISTER OFFSETS (word addressing → *4 for byte offsets)
// ============================================================
#define REG(i) ((i) * 4)

// KEY:     0–3      (0x00 – 0x0C)
// PLAINTEXT/CIPHERTEXT INPUT: 8–11 (0x20 – 0x2C)
// OUTPUT: 12–15     (0x30 – 0x3C)
// CONTROL
#define REG_STCL    REG(16)   // 0x40
#define REG_DONE    REG(17)   // 0x44

// CONTROL BITS
#define ZERO_MASK        0x00000000
#define STCL_BITS        0xF0000000
#define MODE_BITS        0x0C000000

#define START_ENC_MASK   0x80000000
#define CLEAR_ENC_MASK   0x20000000
#define DONE_ENC_MASK    0x80000000

#define START_DEC_MASK   0x40000000
#define CLEAR_DEC_MASK   0x10000000
#define DONE_DEC_MASK    0x40000000


#define MODE_128_MASK    0x00000000
#define MODE_192_MASK    0x04000000
#define MODE_256_MASK    0x08000000

// ============================================================
//  TEST VECTORS AES-128
// ============================================================
uint32_t key128[8] = {
    0x2b7e1516,
    0x28aed2a6,
    0xabf71588,
    0x09cf4f3c,
    0x00000000,
    0x00000000,
    0x00000000,
    0x00000000
};

uint32_t key192[8] = {
    0x8e73b0f7,
    0xda0e6452,
    0xc810f32b,
    0x809079e5,
    0x62f8ead2,
    0x522c6b7b,
    0x00000000,
    0x00000000
};

uint32_t key256[8] = {
    0x603deb10,
    0x15ca71be,
    0x2b73aef0,
    0x857d7781,
    0x1f352c07,
    0x3b6108d7,
    0x2d9810a3,
    0x0914dff4
};

uint32_t plains[4][4] = {
    { 0x6bc1bee2, 0x2e409f96, 0xe93d7e11, 0x7393172a },
    { 0xae2d8a57, 0x1e03ac9c, 0x9eb76fac, 0x45af8e51 },
    { 0x30c81c46, 0xa35ce411, 0xe5fbc119, 0x1a0a52ef },
    { 0xf69f2445, 0xdf4f9b17, 0xad2b417b, 0xe66c3710 }
};

uint32_t ciphers_128[4][4] = {
    { 0x3ad77bb4, 0x0d7a3660, 0xa89ecaf3, 0x2466ef97 },
    { 0xf5d3d585, 0x03b9699d, 0xe785895a, 0x96fdbAAF },
    { 0x43b1cd7f, 0x598ece23, 0x881b00e3, 0xed030688 },
    { 0x7b0c785e, 0x27e8ad3f, 0x82232071, 0x04725dd4 }
};

uint32_t ciphers_192[4][4] = {
    { 0xbd334f1d , 0x6e45f25f, 0xf712a214, 0x571fa5cc }, 
    { 0x97410484 , 0x6d0ad3ad, 0x7734ecb3, 0xecee4eef }, 
    { 0xef7afd22 , 0x70e2e60a, 0xdce0ba2f, 0xace6444e }, 
    { 0x9a4b41ba , 0x738d6c72, 0xfb166916, 0x03c18e0e } 
};

uint32_t ciphers_256[4][4] = {
    { 0xf3eed1bd , 0xb5d2a03c, 0x064b5a7e, 0x3db181f8 },
    { 0x591ccb10 , 0xd410ed26, 0xdc5ba74a, 0x31362870 }, 
    { 0xb6ed21b9 , 0x9ca6f4f9, 0xf153e7b1, 0xbeafed1d }, 
    { 0x23304b7a , 0x39f9f3ff, 0x067d8d8f, 0x9e24ecc7 } 
};

uint32_t debug_128[4][4] = {
    { 0x405A68BB, 0x49C443E9, 0xD61E983F, 0xFB113F2C },
    { 0x56CA6C54, 0x091939F0, 0xD6A7A6E2, 0x53260631 },
    { 0x61D1AEC1, 0x551B02AA, 0x1B041714, 0xA3799420 },
    { 0x56127E57, 0x4B2DB006, 0x34AA42A2, 0xC874D35E }
};

uint32_t debug_256[4][4] = {
    { 0x7EAAD50C, 0xB0D4CC38, 0xA4EBB0A3, 0x9A6CD5D1 },
    { 0xC4E86550, 0xE1697E55, 0x9288FB43, 0x495E88CB },
    { 0x73CD6E96, 0x1180BB53, 0x3FC67B5B, 0x72776F62 },
    { 0xF64EEA7F, 0x9B606D37, 0x132D1A4F, 0xEA40B433 }
};

// ============================================================
//  Helper functions
// ============================================================
void write_block(uint32_t base, int start_reg, uint32_t block[4]) {
    for (int i = 0; i < 4; i++)
        Xil_Out32(base + REG(start_reg + i), block[i]);
}

void write_key(uint32_t base, int start_reg, uint32_t key[8]){
    for (int i = 0; i < 8; i++)
        Xil_Out32(base + REG(start_reg + i), key[i]);
}

void read_block(uint32_t base, int start_reg, uint32_t block[4]) {
    for (int i = 0; i < 4; i++)
        block[i] = Xil_In32(base + REG(start_reg + i));
}

void set_mode(uint32_t base, int mode)
{
    uint32_t r;

    switch (mode) {
        case 128: r = MODE_128_MASK; break;   // 00
        case 192: r = MODE_192_MASK; break;   // 01
        case 256: r = MODE_256_MASK; break;   // 10
        default: r = 0x0C000000; break;  // 11
    }

    Xil_Out32(base + REG_STCL, r);
}

void stcl_module(uint32_t base, uint32_t mask) {
    uint32_t r = Xil_In32(base + REG_STCL);

    r = (r & ~STCL_BITS) | (mask & STCL_BITS); 
    Xil_Out32(base + REG_STCL, r);

    usleep(10);

    r &= ~STCL_BITS;
    Xil_Out32(base + REG_STCL, r);
}

void wait_done(uint32_t base, uint32_t start_mask, uint32_t done_mask) {
    stcl_module(base, start_mask);

    while (!(Xil_In32(base + REG_DONE) & done_mask)) {
        usleep(100);
    }
}

void cipher (uint32_t key[8], uint32_t plain[4], int mode, uint32_t cipher_out[4]){
    set_mode(AES_BASEADDR, mode);
    stcl_module(AES_BASEADDR, CLEAR_ENC_MASK);

    write_key(AES_BASEADDR, 0, key);
    write_block(AES_BASEADDR, 8, plain);

    wait_done(AES_BASEADDR, START_ENC_MASK, DONE_ENC_MASK);

    read_block(AES_BASEADDR, 12, cipher_out);

    stcl_module(AES_BASEADDR, CLEAR_ENC_MASK);
}

void decipher (uint32_t key[8], uint32_t cipher[4], int mode, uint32_t plain_out[4]){
    set_mode(AES_BASEADDR, mode);
    stcl_module(AES_BASEADDR, CLEAR_DEC_MASK);

    write_key(AES_BASEADDR, 0, key);
    write_block(AES_BASEADDR, 8, cipher);

    wait_done(AES_BASEADDR, START_DEC_MASK, DONE_DEC_MASK);

    read_block(AES_BASEADDR, 12, plain_out);

    stcl_module(AES_BASEADDR, CLEAR_DEC_MASK);
}

// ============================================================
//  Tests
// ============================================================
void test_cipher(int mode){
    uint32_t ci_output[4][4];

    if(mode == 128){
        cipher(key128, plains[0], 128, ci_output[0]);
        cipher(key128, plains[1], 128, ci_output[1]);
        cipher(key128, plains[2], 128, ci_output[2]);
        cipher(key128, plains[3], 128, ci_output[3]);
    }else if (mode == 192){
        cipher(key192, plains[0], 192, ci_output[0]);
        cipher(key192, plains[1], 192, ci_output[1]);
        cipher(key192, plains[2], 192, ci_output[2]);
        cipher(key192, plains[3], 192, ci_output[3]);
    }else {
        cipher(key256, plains[0], 256, ci_output[0]);
        cipher(key256, plains[1], 256, ci_output[1]);
        cipher(key256, plains[2], 256, ci_output[2]);
        cipher(key256, plains[3], 256, ci_output[3]);       
    }

    

    xil_printf("  cipher   %d (1) [ %08x %08x %08x %08x ]"
    "  cipher   %d (2) [ %08x %08x %08x %08x ]"
    "  cipher   %d (3) [ %08x %08x %08x %08x ]"
    "  cipher   %d (4) [ %08x %08x %08x %08x ]",
    mode, ci_output[0][0], ci_output[0][1], ci_output[0][2], ci_output[0][3],
    mode, ci_output[1][0], ci_output[1][1], ci_output[1][2], ci_output[1][3],
    mode, ci_output[2][0], ci_output[2][1], ci_output[2][2], ci_output[2][3],
    mode, ci_output[3][0], ci_output[3][1], ci_output[3][2], ci_output[3][3]);
}

void test_decipher(int mode){
    uint32_t de_output[4][4];

    if(mode == 128){
        decipher(key128, ciphers_128[0], 128, de_output[0]);
        decipher(key128, ciphers_128[1], 128, de_output[1]);
        decipher(key128, ciphers_128[2], 128, de_output[2]);
        decipher(key128, ciphers_128[3], 128, de_output[3]);
    }else if (mode == 192){
        decipher(key192, ciphers_192[0], 192, de_output[0]);
        decipher(key192, ciphers_192[1], 192, de_output[1]);
        decipher(key192, ciphers_192[2], 192, de_output[2]);
        decipher(key192, ciphers_192[3], 192, de_output[3]);
    }else {
        decipher(key256, ciphers_256[0], 256, de_output[0]);
        decipher(key256, ciphers_256[1], 256, de_output[1]);
        decipher(key256, ciphers_256[2], 256, de_output[2]);
        decipher(key256, ciphers_256[3], 256, de_output[3]);       
    }

    

    xil_printf("  decipher %d (1) [ %08x %08x %08x %08x ]"
    "  decipher %d (2) [ %08x %08x %08x %08x ]"
    "  decipher %d (3) [ %08x %08x %08x %08x ]"
    "  decipher %d (4) [ %08x %08x %08x %08x ]",
    mode, de_output[0][0], de_output[0][1], de_output[0][2], de_output[0][3],
    mode, de_output[1][0], de_output[1][1], de_output[1][2], de_output[1][3],
    mode, de_output[2][0], de_output[2][1], de_output[2][2], de_output[2][3],
    mode, de_output[3][0], de_output[3][1], de_output[3][2], de_output[3][3]);
}

// ============================================================
//  Main
// ============================================================
int main() {

    uint32_t plain_out[4];
    decipher(key128, ciphers_128[3], 128, plain_out);

    printf(" sol: [ %08x %08x %08x %08x ]\n", plain_out[0], plain_out[1], plain_out[2], plain_out[3]);

    while (1);
    return 0;
}