#include "PowerEvents.h"
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>

static io_connect_t root;
static IONotificationPortRef notifications;
static io_object_t notifier;
static CommutatorPowerHandler handler;

static void powerEvent(void *context, io_service_t service, natural_t message, void *argument) {
    switch (message) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(root, (intptr_t)argument);
        break;
    case kIOMessageSystemWillSleep:
        handler(true, (intptr_t)argument);
        break;
    case kIOMessageSystemHasPoweredOn:
    case kIOMessageSystemWillNotSleep:
        handler(false, 0);
        break;
    }
}

bool CommutatorWatchPower(CommutatorPowerHandler callback) {
    handler = callback;
    root = IORegisterForSystemPower(NULL, &notifications, powerEvent, &notifier);
    if (!root || !notifications) return false;
    IONotificationPortSetDispatchQueue(notifications, dispatch_get_main_queue());
    return true;
}

void CommutatorAllowSleep(intptr_t token) { IOAllowPowerChange(root, token); }
