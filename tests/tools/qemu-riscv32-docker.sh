#!/bin/sh
# Runs a static RV32 ELF with qemu-riscv32-static inside a Docker image, for
# hosts without qemu-user. Use as RV32_RUN=tests/tools/qemu-riscv32-docker.sh
# and set QEMU_DOCKER_IMAGE to an image that has qemu-riscv32-static.
exec docker run -i --rm --network none "${QEMU_DOCKER_IMAGE:?set QEMU_DOCKER_IMAGE}" \
	sh -c 'cat > /tmp/t && chmod +x /tmp/t && exec qemu-riscv32-static /tmp/t' < "$1"
