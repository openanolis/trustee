// SPDX-License-Identifier: Apache-2.0
// Legacy GET_REPORT0 / GET_QUOTE framing follows Alibaba Cloud's attester-go
// (attestation-agent/attester-go/platform/tdx/{report,qgs}.go) and Intel DCAP.

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const tsmPath = "/sys/kernel/config/tsm/report"

type quoteFailure struct {
	stage string
	err   error
}

func (e quoteFailure) Error() string { return e.stage + ": " + e.err.Error() }
func (e quoteFailure) Unwrap() error { return e.err }

func quoteErrorLabel(err error) string {
	var cause quoteFailure
	if !errors.As(err, &cause) {
		return "quote:collect"
	}
	result := "quote:" + cause.stage
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.EINTR:
			return result + ":EINTR"
		case syscall.EIO:
			return result + ":EIO"
		case syscall.EBUSY:
			return result + ":EBUSY"
		case syscall.EAGAIN:
			return result + ":EAGAIN"
		case syscall.ETIMEDOUT:
			return result + ":ETIMEDOUT"
		case syscall.ENOTTY:
			return result + ":ENOTTY"
		}
		return fmt.Sprintf("%s:errno_%d", result, uint64(errno))
	}
	return result
}

func collectQuote(mode string, reportData []byte) ([]byte, error) {
	if len(reportData) > 64 {
		return nil, quoteFailure{"input", errors.New("report data exceeds 64 bytes")}
	}
	if mode == "tsm" {
		quote, err := tsmQuote(reportData)
		if err != nil {
			return nil, quoteFailure{"tsm", err}
		}
		return quote, nil
	}
	return ioctlQuote(reportData)
}

func tsmQuote(reportData []byte) ([]byte, error) {
	dir, err := os.MkdirTemp(tsmPath, "trustee-perf-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(dir)
	provider, err := os.ReadFile(filepath.Join(dir, "provider"))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(provider)) != "tdx_guest" {
		return nil, errors.New("TSM report provider is not tdx_guest")
	}
	var data [64]byte
	copy(data[:], reportData)
	if err := os.WriteFile(filepath.Join(dir, "inblob"), data[:], 0o600); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "outblob"))
}

func ioctl(fd, code uintptr, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, code, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func ioctlCode(direction, number, size uintptr) uintptr {
	return direction<<30 | size<<16 | 'T'<<8 | number
}

func ioctlQuote(reportData []byte) ([]byte, error) {
	f, err := os.OpenFile("/dev/tdx_guest", os.O_RDWR|os.O_SYNC, 0)
	if err != nil {
		return nil, quoteFailure{"open", err}
	}
	defer f.Close()
	var report struct {
		Data   [64]byte
		Report [1024]byte
	}
	copy(report.Data[:], reportData)
	if err := ioctl(f.Fd(), ioctlCode(3, 1, unsafe.Sizeof(report)), unsafe.Pointer(&report)); err != nil {
		return nil, quoteFailure{"get_report0", err}
	}

	const transportHeader = 24
	const prefix = 4
	const qgsHeader = 24
	const qgsLength = qgsHeader + 1024
	blob := make([]byte, 16*1024)
	var pin runtime.Pinner
	pin.Pin(&blob[0])
	defer pin.Unpin()
	le := binary.LittleEndian
	le.PutUint64(blob[0:], 1) // transport version
	le.PutUint32(blob[16:], prefix+qgsLength)
	binary.BigEndian.PutUint32(blob[transportHeader:], qgsLength)
	qgs := blob[transportHeader+prefix:]
	le.PutUint16(qgs[0:], 1) // QGS major
	le.PutUint16(qgs[2:], 1) // QGS minor
	le.PutUint32(qgs[8:], qgsLength)
	le.PutUint32(qgs[16:], uint32(len(report.Report)))
	copy(qgs[qgsHeader:], report.Report[:])

	req := struct{ Buffer, Length uint64 }{uint64(uintptr(unsafe.Pointer(&blob[0]))), uint64(len(blob))}
	for _, dir := range []uintptr{2, 3, 1} {
		err = ioctl(f.Fd(), ioctlCode(dir, 4, unsafe.Sizeof(req)), unsafe.Pointer(&req))
		if !errors.Is(err, syscall.ENOTTY) {
			break
		}
	}
	if err != nil {
		return nil, quoteFailure{"get_quote", err}
	}
	if status := le.Uint64(blob[8:]); status != 0 {
		return nil, quoteFailure{fmt.Sprintf("driver_status_0x%x", status), errors.New("GET_QUOTE driver status")}
	}
	outLen := int(le.Uint32(blob[20:]))
	if outLen < prefix+qgsHeader || outLen > len(blob)-transportHeader ||
		int(binary.BigEndian.Uint32(blob[transportHeader:])) != outLen-prefix {
		return nil, quoteFailure{"transport", errors.New("GET_QUOTE returned an invalid transport size")}
	}
	return parseQGSQuote(qgs[:outLen-prefix])
}

func parseQGSQuote(msg []byte) ([]byte, error) {
	le := binary.LittleEndian
	if len(msg) < 24 || le.Uint16(msg) != 1 || le.Uint32(msg[4:]) != 1 ||
		int(le.Uint32(msg[8:])) != len(msg) {
		return nil, quoteFailure{"qgs_header", errors.New("invalid QGS response header")}
	}
	if code := le.Uint32(msg[12:]); code != 0 {
		return nil, quoteFailure{fmt.Sprintf("qgs_status_0x%x", code), errors.New("QGS response status")}
	}
	start := 24 + int(le.Uint32(msg[16:]))
	size := int(le.Uint32(msg[20:]))
	if size == 0 || start+size > len(msg) {
		return nil, quoteFailure{"qgs_body", errors.New("invalid QGS quote bounds")}
	}
	return append([]byte(nil), msg[start:start+size]...), nil
}

func checkQuoteBinding(quote, reportData []byte) error {
	if len(quote) < 48 {
		return errors.New("truncated TDX quote")
	}
	// Quote v4 has a 48-byte header. In v5 a u16 type and u32 size
	// precede the body. Both TD report-body versions put REPORTDATA at 520.
	var offset int
	switch binary.LittleEndian.Uint16(quote) {
	case 4:
		offset = 48 + 520
	case 5:
		offset = 54 + 520
	default:
		return errors.New("unexpected TDX quote version")
	}
	if binary.LittleEndian.Uint32(quote[4:]) != 0x81 || offset+64 > len(quote) {
		return errors.New("invalid TDX quote body")
	}
	var data [64]byte
	copy(data[:], reportData)
	if [64]byte(quote[offset:offset+64]) != data {
		return errors.New("quote REPORTDATA does not match request")
	}
	return nil
}
