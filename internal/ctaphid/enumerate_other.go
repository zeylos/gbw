//go:build !linux

package ctaphid

// SystemEnumerator returns an enumerator without devices: only Linux hidraw is supported.
func SystemEnumerator() Enumerator { return noDevices{} }

type noDevices struct{}

func (noDevices) Devices() ([]DeviceInfo, error) { return nil, nil }
