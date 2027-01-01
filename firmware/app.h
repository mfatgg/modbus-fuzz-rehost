/* A small Modbus TCP server application on top of nanoMODBUS. Shared by the
 * RISC-V firmware and the host libFuzzer build, so both fuzz the same code. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "nanomodbus.h"

extern nmbs_t nmbs;

/* Reset all application and server state. */
void app_reset(void);

/* Serve the bytes of one TCP connection until they are used up or the server
 * drops the connection. */
void app_serve(const uint8_t* data, uint32_t len);

/* Transport read. Not static: the emulator checks its destination bounds. */
int32_t platform_read(uint8_t* buf, uint16_t count, int32_t timeout_ms, void* arg);
