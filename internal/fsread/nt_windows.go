//go:build windows

package fsread

import (
	"syscall"
	"unsafe"
)

// The only calls missing from syscall. Both DLLs are loaded by Windows
// before the program starts. No name comes from a path or a flag.
var (
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	ntCreateFile      = ntdll.NewProc("NtCreateFile")
	queryDosDevice    = kernel32.NewProc("QueryDosDeviceW")
	volumeInformation = kernel32.NewProc("GetVolumeInformationByHandleW")
	finalPathName     = kernel32.NewProc("GetFinalPathNameByHandleW")
)

// UNICODE_STRING (winternl.h). Lengths are bytes. Only MaximumLength
// includes the terminating zero.
type unicodeString struct {
	length, maximumLength uint16
	buffer                *uint16
}

// OBJECT_ATTRIBUTES (winternl.h). The two optional security pointers
// are always null.
type objectAttributes struct {
	length                   uint32
	rootDirectory            syscall.Handle
	objectName               *unicodeString
	attributes               uint32
	securityDescriptor       uintptr
	securityQualityOfService uintptr
}

// IO_STATUS_BLOCK (winternl.h). The first field is a union of NTSTATUS
// and a pointer. We use only the status returned by NtCreateFile.
type ioStatusBlock struct {
	status, information uintptr
}

// On amd64 and arm64 the pointer fields are aligned to 8 bytes even
// after a 32-bit length. Check the offsets as well as the total sizes.
const ptrSize = unsafe.Sizeof(uintptr(0))

var (
	_ [ptrSize]byte     = [unsafe.Alignof(unicodeString{})]byte{}
	_ [ptrSize]byte     = [unsafe.Alignof(objectAttributes{})]byte{}
	_ [ptrSize]byte     = [unsafe.Alignof(ioStatusBlock{})]byte{}
	_ [2 * ptrSize]byte = [unsafe.Sizeof(unicodeString{})]byte{}
	_ [ptrSize]byte     = [unsafe.Offsetof(unicodeString{}.buffer)]byte{}
	_ [6 * ptrSize]byte = [unsafe.Sizeof(objectAttributes{})]byte{}
	_ [ptrSize]byte     = [unsafe.Offsetof(objectAttributes{}.rootDirectory)]byte{}
	_ [2 * ptrSize]byte = [unsafe.Offsetof(objectAttributes{}.objectName)]byte{}
	_ [3 * ptrSize]byte = [unsafe.Offsetof(objectAttributes{}.attributes)]byte{}
	_ [4 * ptrSize]byte = [unsafe.Offsetof(objectAttributes{}.securityDescriptor)]byte{}
	_ [2 * ptrSize]byte = [unsafe.Sizeof(ioStatusBlock{})]byte{}
	_ [ptrSize]byte     = [unsafe.Offsetof(ioStatusBlock{}.information)]byte{}
	// BY_HANDLE_FILE_INFORMATION (fileapi.h) is already in syscall.
	_ [52]byte = [unsafe.Sizeof(syscall.ByHandleFileInformation{})]byte{}
)

const (
	caseInsensitive  = 0x40       // OBJ_CASE_INSENSITIVE
	readAttributes   = 0x80       // FILE_READ_ATTRIBUTES
	readData         = 0x01       // FILE_READ_DATA or FILE_LIST_DIRECTORY
	openExisting     = 0x01       // FILE_OPEN
	openReparsePoint = 0x00200000 // FILE_OPEN_REPARSE_POINT
	synchronousIO    = 0x20       // FILE_SYNCHRONOUS_IO_NONALERT
	noRecall         = 0x00400000 // FILE_OPEN_NO_RECALL

	deviceFile         = 0x40     // FILE_ATTRIBUTE_DEVICE
	offlineFile        = 0x1000   // FILE_ATTRIBUTE_OFFLINE
	recallOnOpen       = 0x40000  // FILE_ATTRIBUTE_RECALL_ON_OPEN
	recallOnDataAccess = 0x400000 // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

// ntOpenReadOnly opens one existing name. The only absolute name is the volume
// root. An empty relative name reopens the parent for a fresh listing.
func ntOpenReadOnly(parent fileHandle, name string, want Kind) (fileHandle, error) {
	buf, err := syscall.UTF16FromString(name)
	if err != nil || len(buf)-1 > 255 {
		return 0, ErrNameTooLong
	}
	obj := unicodeString{
		length:        uint16(2 * (len(buf) - 1)),
		maximumLength: uint16(2 * len(buf)),
		buffer:        &buf[0],
	}
	oa := objectAttributes{
		length:        uint32(unsafe.Sizeof(objectAttributes{})),
		rootDirectory: parent,
		objectName:    &obj,
		attributes:    caseInsensitive,
	}
	access := uintptr(syscall.SYNCHRONIZE | readAttributes)
	if want == KindDir || want == KindFile {
		access |= readData
	}
	const share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	const options = openReparsePoint | synchronousIO | noRecall
	var h fileHandle
	var iosb ioStatusBlock
	status, _, _ := ntCreateFile.Call(
		uintptr(unsafe.Pointer(&h)), access, uintptr(unsafe.Pointer(&oa)),
		uintptr(unsafe.Pointer(&iosb)), 0, 0, share, openExisting, options, 0, 0)
	// NtCreateFile returns a 32-bit NTSTATUS (ntstatus.h), not GetLastError.
	switch uint32(status) {
	case 0: // STATUS_SUCCESS
		return h, nil
	case 0xc0000034, // STATUS_OBJECT_NAME_NOT_FOUND
		0xc000003a, // STATUS_OBJECT_PATH_NOT_FOUND
		0xc0000103, // STATUS_NOT_A_DIRECTORY
		0xc000000f: // STATUS_NO_SUCH_FILE
		return 0, ErrNotExist
	case 0xc0000022, // STATUS_ACCESS_DENIED
		0xc0000043: // STATUS_SHARING_VIOLATION
		return 0, ErrPermission
	case 0xc000050b: // STATUS_REPARSE_POINT_ENCOUNTERED
		return 0, ErrSymlink
	case 0xc0000106: // STATUS_NAME_TOO_LONG
		return 0, ErrNameTooLong
	default:
		return 0, ErrIO
	}
}

// QueryDosDeviceW returns the current mapping first, then old mappings.
func driveDevice(drive string) string {
	p, err := syscall.UTF16PtrFromString(drive)
	if err != nil {
		return ""
	}
	var target [512]uint16
	n, _, _ := queryDosDevice.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&target[0])), uintptr(len(target)))
	if n == 0 || n > uintptr(len(target)) {
		return ""
	}
	return syscall.UTF16ToString(target[:n])
}

func isNTFS(h fileHandle) bool {
	var fs [32]uint16
	ok, _, _ := volumeInformation.Call(uintptr(h), 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&fs[0])), uintptr(len(fs)))
	return ok != 0 && syscall.UTF16ToString(fs[:]) == "NTFS"
}

// GetFinalPathNameByHandleW returns the required buffer size on overflow.
// Request the normalized name without the drive or volume prefix.
func finalName(h fileHandle, buf []uint16) uint32 {
	const volumeNameNone = 8 // VOLUME_NAME_NONE
	n, _, _ := finalPathName.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), volumeNameNone)
	return uint32(n)
}
