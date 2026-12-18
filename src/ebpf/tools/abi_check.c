/* abi_check: print the userspace view of the shared ABI and fail if the
 * struct size has drifted (the compile-time assert in rose_abi.h fires
 * first; this gives the harness a runtime-visible check). */
#include <stdio.h>
#include "rose_abi.h"

int main(void)
{
	printf("sizeof(struct rose_bundle)=%zu ROSE_BUNDLE_SIZE=%d "
	       "abi_version=%d\n",
	       sizeof(struct rose_bundle), ROSE_BUNDLE_SIZE,
	       ROSE_ABI_VERSION);
	return sizeof(struct rose_bundle) == ROSE_BUNDLE_SIZE ? 0 : 1;
}