#include <stdbool.h>
#include <stdint.h>

typedef char * _Nullable (*CommutatorDesktopRequest)(const char * _Nonnull request);
// Both tray callbacks run on the main thread. Strings are borrowed for one call.
typedef void (*CommutatorTrayRender)(const char * _Nonnull snapshot);
// Main thread, before run and on appearance changes. Opaque sRGB, 0xRRGGBB.
void commutator_desktop_accent(uint32_t rgb);
bool commutator_desktop_run(CommutatorDesktopRequest _Nonnull request, CommutatorTrayRender _Nonnull render);
void commutator_tray_action(const char * _Nonnull action);
