package ctaphid

const (
	fidoUsagePage = 0xF1D0
	fidoUsage     = 0x01
	maxDescDepth  = 32
	maxPushDepth  = 16
)

// IsFIDODescriptor reports whether a HID report descriptor has exactly one top-level collection, that this
// collection is an application collection with usage page 0xF1D0 and usage 0x01, and that the descriptor has no
// Report ID item: gbw writes unnumbered reports, so a composite descriptor must not get them. A malformed
// descriptor gives false.
func IsFIDODescriptor(desc []byte) bool {
	var (
		page   uint32
		stack  []uint32
		usages []usage
		depth  int
		found  bool
		tops   int
	)
	for i := 0; i < len(desc); {
		prefix := desc[i]
		i++
		if prefix == 0xFE {
			if i+2 > len(desc) {
				return false
			}
			i += 2 + int(desc[i])
			if i > len(desc) {
				return false
			}
			continue
		}
		size := int(prefix & 3)
		if size == 3 {
			size = 4
		}
		if i+size > len(desc) {
			return false
		}
		var v uint32
		for k := 0; k < size; k++ {
			v |= uint32(desc[i+k]) << (8 * k)
		}
		i += size
		typ, tag := (prefix>>2)&3, prefix>>4
		switch typ {
		case 0: // main
			switch tag {
			case 0xA:
				if depth == 0 {
					tops++
					found = v&0xFF == 0x01 && hasFIDOUsage(page, usages)
				}
				depth++
				if depth > maxDescDepth {
					return false
				}
			case 0xC:
				depth--
				if depth < 0 {
					return false
				}
			}
			usages = usages[:0]
		case 1: // global
			switch tag {
			case 0x0:
				page = v
			case 0x8:
				return false
			case 0xA:
				if len(stack) >= maxPushDepth {
					return false
				}
				stack = append(stack, page)
			case 0xB:
				if len(stack) == 0 {
					return false
				}
				page = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
			}
		case 2: // local
			if tag == 0x0 {
				usages = append(usages, usage{v, size == 4})
				if len(usages) > 64 {
					usages = usages[1:]
				}
			}
		}
	}
	return found && tops == 1 && depth == 0
}

type usage struct {
	v        uint32
	extended bool
}

func hasFIDOUsage(page uint32, usages []usage) bool {
	for _, u := range usages {
		if u.extended && u.v == fidoUsagePage<<16|fidoUsage || !u.extended && page == fidoUsagePage && u.v == fidoUsage {
			return true
		}
	}
	return false
}
