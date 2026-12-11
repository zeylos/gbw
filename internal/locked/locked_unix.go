//go:build linux || darwin

package locked

import (
	"os"

	"golang.org/x/sys/unix"
)

// Layout: guard page, data pages, guard page. The data ends at the
// trailing guard page.
func alloc(size int) (region, data []byte, locked bool, err error) {
	ps := os.Getpagesize()
	pages := (size + ps - 1) / ps
	region, err = unix.Mmap(-1, 0, (pages+2)*ps, unix.PROT_NONE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, nil, false, err
	}
	pagesBytes := region[ps : ps+pages*ps]
	if err = unix.Mprotect(pagesBytes, unix.PROT_READ|unix.PROT_WRITE); err != nil {
		_ = unix.Munmap(region)
		return nil, nil, false, err
	}
	if err = unix.Mlock(pagesBytes); err != nil {
		reportLockFailure(err)
	} else {
		locked = true
	}
	adviseData(pagesBytes)
	end := ps + pages*ps
	data = region[end-size : end : end]
	return region, data, locked, nil
}

func free(region, data []byte, locked bool) {
	ps := os.Getpagesize()
	if locked {
		_ = unix.Munlock(region[ps : len(region)-ps])
	}
	_ = unix.Munmap(region)
}

// HardenProcess disables core dumps and debugger attach for the process.
func HardenProcess() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return err
	}
	return denyDebugger()
}
