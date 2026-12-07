/*
 * Three bytes of initialized .data, linked in front of the AES objects (and
 * kept with --undefined=early_data) to check that the RAM S-box tables are
 * still 256-byte aligned when other .data comes first.
 */
volatile unsigned char early_data[3] = {1, 2, 3};
