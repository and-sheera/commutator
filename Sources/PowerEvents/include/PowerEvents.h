#pragma once
#include <stdint.h>
#include <stdbool.h>

// One listener for the lifetime of the launchd process. Acknowledge sleep
// after withdrawing client access, not after waking.
typedef void (*CommutatorPowerHandler)(bool sleeping, intptr_t token);
bool CommutatorWatchPower(CommutatorPowerHandler callback);
void CommutatorAllowSleep(intptr_t token);
