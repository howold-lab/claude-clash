package process

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"unsafe"
)

var processDiscovery sync.Mutex
var processHints struct {
	sync.Mutex
	pids []uint32
}

func procInfo(call, pid, flavor, argument uintptr, buffer []byte) (int, error) {
	var pointer unsafe.Pointer
	if len(buffer) != 0 {
		pointer = unsafe.Pointer(&buffer[0])
	}
	n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, call, pid, flavor, argument, uintptr(pointer), uintptr(len(buffer)))
	runtime.KeepAlive(buffer)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func socketMatch(pid uint32, protocol uint32, ip netip.Addr, port int) int {
	size, err := procInfo(2, uintptr(pid), procPIDListFDs, 0, nil)
	if err != nil || size <= 0 {
		return 0
	}
	fds := make([]byte, size+64*procFDInfoSize)
	count, err := procInfo(2, uintptr(pid), procPIDListFDs, 0, fds)
	if err != nil {
		return 0
	}
	var socket [procSocketInfoSize]byte
	result := 0
	for i := 0; i+procFDInfoSize <= count; i += procFDInfoSize {
		if binary.NativeEndian.Uint32(fds[i+procFDTypeOffset:]) != procFDSocket {
			continue
		}
		fd := binary.NativeEndian.Uint32(fds[i:])
		n, err := procInfo(3, uintptr(pid), procPIDFDSocketInfo, uintptr(fd), socket[:])
		if err != nil || n != len(socket) {
			continue
		}
		if binary.NativeEndian.Uint32(socket[procSocketProtocolOffset:]) != protocol {
			continue
		}
		kind := binary.NativeEndian.Uint32(socket[procSocketKindOffset:])
		if kind != 1 && kind != 2 {
			continue
		}
		if int(binary.BigEndian.Uint16(socket[procSocketPortOffset:])) != port {
			continue
		}
		flag := socket[procSocketVFlagOffset]
		var local netip.Addr
		if ip.Is4() && flag&1 != 0 {
			local = netip.AddrFrom4([4]byte(socket[procSocketIPv4Offset : procSocketIPv4Offset+4]))
		} else if !ip.Is4() && flag&2 != 0 {
			local = netip.AddrFrom16([16]byte(socket[procSocketIPv6Offset : procSocketIPv6Offset+16]))
		} else {
			continue
		}
		if local == ip {
			return 2
		}
		if protocol == syscall.IPPROTO_UDP && local.IsUnspecified() {
			result = 1
		}
	}
	return result
}

func findProcessName(network string, ip netip.Addr, port int) (uint32, string, error) {
	protocol := uint32(syscall.IPPROTO_TCP)
	switch network {
	case TCP:
	case UDP:
		protocol = syscall.IPPROTO_UDP
	default:
		return 0, "", ErrInvalidNetwork
	}
	if !ip.IsValid() || port <= 0 || port > 65535 {
		return 0, "", ErrNotFound
	}
	ip = ip.Unmap()
	findHint := func() string {
		processHints.Lock()
		pids := slices.Clone(processHints.pids)
		processHints.Unlock()
		for _, pid := range pids {
			if socketMatch(pid, protocol, ip, port) == 2 {
				if path, err := getExecPathFromPID(pid); err == nil {
					return path
				}
			}
		}
		return ""
	}
	if path := findHint(); path != "" {
		return 0, path, nil
	}
	processDiscovery.Lock()
	defer processDiscovery.Unlock()
	if path := findHint(); path != "" {
		return 0, path, nil
	}
	size, err := procInfo(1, 1, 0, 0, nil)
	if err != nil || size <= 0 {
		return 0, "", ErrNotFound
	}
	buffer := make([]byte, size+128*4)
	count, err := procInfo(1, 1, 0, 0, buffer)
	if err != nil {
		return 0, "", err
	}
	pids := make([]uint32, 0, count/4)
	for i := 0; i+4 <= count; i += 4 {
		pids = append(pids, binary.NativeEndian.Uint32(buffer[i:]))
	}
	slices.Sort(pids)
	slices.Reverse(pids)
	var fallback string
	for _, pid := range pids {
		if pid == 0 {
			continue
		}
		if result := socketMatch(pid, protocol, ip, port); result != 0 {
			path, err := getExecPathFromPID(pid)
			if err != nil {
				continue
			}
			if result == 1 {
				fallback = path
				continue
			}
			// Cache only PID candidates; every connection rechecks its live socket ownership.
			processHints.Lock()
			processHints.pids = append([]uint32{pid}, processHints.pids...)
			if len(processHints.pids) > 32 {
				processHints.pids = processHints.pids[:32]
			}
			processHints.Unlock()
			return 0, path, nil
		}
	}
	if fallback != "" {
		return 0, fallback, nil
	}
	return 0, "", ErrNotFound
}

func getExecPathFromPID(pid uint32) (string, error) {
	buffer := make([]byte, 4096)
	_, err := procInfo(2, uintptr(pid), 11, 0, buffer)
	if err != nil {
		return "", err
	}
	// PROC_PIDPATHINFO fills the buffer but returns zero on success.
	if end := bytes.IndexByte(buffer, 0); end >= 0 {
		buffer = buffer[:end]
	}
	if len(buffer) == 0 {
		return "", ErrNotFound
	}
	return string(buffer), nil
}
