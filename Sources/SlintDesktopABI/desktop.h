#include <stdbool.h>

typedef char * _Nullable (*CommutatorDesktopRequest)(const char * _Nonnull request);
bool commutator_desktop_run(CommutatorDesktopRequest _Nonnull request);
