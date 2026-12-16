package twofactor

import (
	"errors"
	"fmt"
	"strings"
)

// This file holds a minimal QR code encoder (ISO/IEC 18004), enough to draw
// an otpauth:// URI: byte mode, error correction level M, versions 1 to 40,
// and the mask with the lowest penalty.

// ErrQRCodeTooLong is returned for text longer than a QR code holds.
var ErrQRCodeTooLong = errors.New("twofactor: the text is too long for a QR code")

// QRCodeSVG returns an SVG image of a QR code holding text, size pixels wide
// and high, with the quiet zone of four modules that scanners need. Show it
// to the user with the otpauth:// URI of [Setup.URI], so they can scan it
// with an authenticator app.
func QRCodeSVG(text string, size int) (string, error) {
	qr, err := encodeQR([]byte(text))
	if err != nil {
		return "", err
	}

	const quiet = 4
	n := qr.size + 2*quiet
	var path strings.Builder
	for y := range qr.size {
		for x := range qr.size {
			if qr.modules[y][x] {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}

	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#ffffff"/><path fill="#000000" d="%s"/></svg>`,
		size, size, n, n, path.String(),
	), nil
}

// qrCode is an encoded symbol: modules[y][x] is true for a dark module.
type qrCode struct {
	version  int
	size     int
	modules  [][]bool
	function [][]bool
}

// Error correction codewords per block, and the number of blocks, for level
// M, indexed by version (index 0 is unused).
var (
	qrECCPerBlock = [41]int{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28}
	qrECCBlocks   = [41]int{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49}
)

// qrFormatLevelM is the two format bits of error correction level M.
const qrFormatLevelM = 0

func encodeQR(data []byte) (*qrCode, error) {
	version := 0
	for v := 1; v <= 40; v++ {
		if 4+qrCountBits(v)+8*len(data) <= qrDataCodewords(v)*8 {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, ErrQRCodeTooLong
	}

	// The data bits: byte mode, the length, the bytes, a terminator, and
	// padding to the capacity.
	capacity := qrDataCodewords(version) * 8
	var bits qrBits
	bits.append(0b0100, 4)
	bits.append(len(data), qrCountBits(version))
	for _, b := range data {
		bits.append(int(b), 8)
	}
	bits.append(0, min(4, capacity-len(bits)))
	bits.append(0, (8-len(bits)%8)%8)
	for pad := 0xec; len(bits) < capacity; pad ^= 0xec ^ 0x11 {
		bits.append(pad, 8)
	}
	codewords := make([]byte, len(bits)/8)
	for i, bit := range bits {
		if bit {
			codewords[i>>3] |= 1 << (7 - i&7)
		}
	}

	qr := newQRCode(version)
	qr.drawFunctionPatterns()
	qr.drawCodewords(qrAddECC(codewords, version))

	best, lowest := 0, -1
	for mask := range 8 {
		qr.applyMask(mask)
		qr.drawFormatBits(mask)
		if penalty := qr.penalty(); lowest < 0 || penalty < lowest {
			best, lowest = mask, penalty
		}
		qr.applyMask(mask) // XOR again to undo it.
	}
	qr.applyMask(best)
	qr.drawFormatBits(best)

	return qr, nil
}

func newQRCode(version int) *qrCode {
	size := version*4 + 17
	qr := &qrCode{version: version, size: size}
	qr.modules = make([][]bool, size)
	qr.function = make([][]bool, size)
	for i := range size {
		qr.modules[i] = make([]bool, size)
		qr.function[i] = make([]bool, size)
	}

	return qr
}

// qrCountBits returns the width of the byte mode length field.
func qrCountBits(version int) int {
	if version <= 9 {
		return 8
	}

	return 16
}

// qrRawModules returns the number of modules that hold data and error
// correction in a symbol of version, after the function patterns.
func qrRawModules(version int) int {
	result := (16*version+128)*version + 64
	if version >= 2 {
		align := version/7 + 2
		result -= (25*align-10)*align - 55
		if version >= 7 {
			result -= 36
		}
	}

	return result
}

// qrDataCodewords returns the number of 8-bit data codewords in a symbol of
// version at level M.
func qrDataCodewords(version int) int {
	return qrRawModules(version)/8 - qrECCPerBlock[version]*qrECCBlocks[version]
}

type qrBits []bool

func (b *qrBits) append(value, length int) {
	for i := length - 1; i >= 0; i-- {
		*b = append(*b, (value>>i)&1 == 1)
	}
}

func (qr *qrCode) set(x, y int, dark bool) {
	qr.modules[y][x] = dark
	qr.function[y][x] = true
}

func (qr *qrCode) drawFunctionPatterns() {
	for i := range qr.size {
		qr.set(6, i, i%2 == 0)
		qr.set(i, 6, i%2 == 0)
	}

	qr.drawFinder(3, 3)
	qr.drawFinder(qr.size-4, 3)
	qr.drawFinder(3, qr.size-4)

	positions := qr.alignmentPositions()
	last := len(positions) - 1
	for i, x := range positions {
		for j, y := range positions {
			if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					qr.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}

	// Reserve the format areas; drawFormatBits fills them in.
	qr.drawFormatBits(0)
	qr.drawVersion()
}

func (qr *qrCode) drawFinder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || x >= qr.size || y < 0 || y >= qr.size {
				continue
			}
			dist := max(abs(dx), abs(dy))
			qr.set(x, y, dist != 2 && dist != 4)
		}
	}
}

func (qr *qrCode) alignmentPositions() []int {
	if qr.version == 1 {
		return nil
	}
	count := qr.version/7 + 2
	step := (qr.version*8 + count*3 + 5) / (count*4 - 4) * 2
	positions := make([]int, count)
	positions[0] = 6
	for i, pos := count-1, qr.size-7; i >= 1; i, pos = i-1, pos-step {
		positions[i] = pos
	}

	return positions
}

func (qr *qrCode) drawFormatBits(mask int) {
	data := qrFormatLevelM<<3 | mask
	rem := data
	for range 10 {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>i)&1 == 1 }

	for i := 0; i <= 5; i++ {
		qr.set(8, i, bit(i))
	}
	qr.set(8, 7, bit(6))
	qr.set(8, 8, bit(7))
	qr.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		qr.set(14-i, 8, bit(i))
	}

	for i := range 8 {
		qr.set(qr.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		qr.set(8, qr.size-15+i, bit(i))
	}
	qr.set(8, qr.size-8, true)
}

func (qr *qrCode) drawVersion() {
	if qr.version < 7 {
		return
	}
	rem := qr.version
	for range 12 {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1f25)
	}
	bits := qr.version<<12 | rem
	for i := range 18 {
		dark := (bits>>i)&1 == 1
		a, b := qr.size-11+i%3, i/3
		qr.set(a, b, dark)
		qr.set(b, a, dark)
	}
}

// drawCodewords places data in the zigzag order of the standard, two columns
// at a time from the right, skipping the vertical timing pattern.
func (qr *qrCode) drawCodewords(data []byte) {
	i := 0
	for right := qr.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := range qr.size {
			for j := range 2 {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = qr.size - 1 - vert
				}
				if !qr.function[y][x] && i < len(data)*8 {
					qr.modules[y][x] = (data[i>>3]>>(7-i&7))&1 == 1
					i++
				}
			}
		}
	}
}

func (qr *qrCode) applyMask(mask int) {
	for y := range qr.size {
		for x := range qr.size {
			if qr.function[y][x] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (x/3+y/2)%2 == 0
			case 5:
				invert = x*y%2+x*y%3 == 0
			case 6:
				invert = (x*y%2+x*y%3)%2 == 0
			case 7:
				invert = ((x+y)%2+x*y%3)%2 == 0
			}
			qr.modules[y][x] = qr.modules[y][x] != invert
		}
	}
}

// penalty scores the symbol by the four rules of the standard: long runs,
// 2x2 blocks, finder-like patterns, and an unbalanced share of dark modules.
func (qr *qrCode) penalty() int {
	n := qr.size
	at := func(x, y int, vertical bool) bool {
		if vertical {
			return qr.modules[x][y]
		}
		return qr.modules[y][x]
	}

	score := 0
	finderLike := [2][11]bool{
		{true, false, true, true, true, false, true, false, false, false, false},
		{false, false, false, false, true, false, true, true, true, false, true},
	}
	for _, vertical := range []bool{false, true} {
		for y := range n {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, vertical) == at(x-1, y, vertical) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			for x := 0; x+11 <= n; x++ {
				for _, pattern := range finderLike {
					matches := true
					for k, dark := range pattern {
						if at(x+k, y, vertical) != dark {
							matches = false
							break
						}
					}
					if matches {
						score += 40
					}
				}
			}
		}
	}

	dark := 0
	for y := range n {
		for x := range n {
			if qr.modules[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n {
				c := qr.modules[y][x]
				if c == qr.modules[y][x+1] && c == qr.modules[y+1][x] && c == qr.modules[y+1][x+1] {
					score += 3
				}
			}
		}
	}
	percent := dark * 100 / (n * n)
	score += abs(percent-50) / 5 * 10

	return score
}

// qrAddECC splits data into the blocks of version, appends each block's
// Reed-Solomon error correction, and interleaves the blocks.
func qrAddECC(data []byte, version int) []byte {
	blocks, eccLen := qrECCBlocks[version], qrECCPerBlock[version]
	raw := qrRawModules(version) / 8
	short := blocks - raw%blocks
	shortLen := raw / blocks

	divisor := qrRSDivisor(eccLen)
	all := make([][]byte, 0, blocks)
	k := 0
	for i := range blocks {
		dataLen := shortLen - eccLen
		if i >= short {
			dataLen++
		}
		block := append([]byte(nil), data[k:k+dataLen]...)
		k += dataLen
		ecc := qrRSRemainder(block, divisor)
		if i < short {
			block = append(block, 0)
		}
		all = append(all, append(block, ecc...))
	}

	result := make([]byte, 0, raw)
	for i := range all[0] {
		for j, block := range all {
			if i != shortLen-eccLen || j >= short {
				result = append(result, block[i])
			}
		}
	}

	return result
}

func qrRSDivisor(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range result {
			result[j] = qrGFMul(result[j], root)
			if j+1 < len(result) {
				result[j] ^= result[j+1]
			}
		}
		root = qrGFMul(root, 0x02)
	}

	return result
}

func qrRSRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, coef := range divisor {
			result[i] ^= qrGFMul(coef, factor)
		}
	}

	return result
}

// qrGFMul multiplies in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
func qrGFMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11d)
		z ^= int((y>>i)&1) * int(x)
	}

	return byte(z)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}

	return n
}
