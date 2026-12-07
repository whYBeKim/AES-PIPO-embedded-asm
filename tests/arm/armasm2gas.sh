#!/usr/bin/env bash
# Usage: armasm2gas.sh PIPO_verN.s > out.s
# Translates the Keil armasm directives (AREA, ENTRY, EXPORT, END, ';'
# comments) to GNU as. Instruction lines are passed through unchanged;
# run_all.sh checks that.
tr -d '\r' < "$1" | sed -e 's/;/@/' \
  -e 's/^[[:space:]]*AREA .*/\t.syntax unified\n\t.cpu cortex-m4\n\t.thumb\n\t.text/' \
  -e 's/^[[:space:]]*ENTRY[[:space:]]*$//' \
  -e 's/^[[:space:]]*EXPORT[[:space:]]\+\([A-Za-z_0-9]\+\)[[:space:]]*$/\t.global \1\n\t.type \1, %function/' \
  -e 's/^\(__PIPO\)[[:space:]]*$/\t.thumb_func\n\1:/' \
  -e 's/^[[:space:]]*END[[:space:]]*$//'
