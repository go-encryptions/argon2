package argon2

import (
	"errors"
	"fmt"
	"math"
)

// Mode selects the Argon2 variant (RFC 9106 section 3.1, "y").
type Mode uint8

const (
	// Argon2d is data-dependent: fastest, and not side-channel resistant.
	Argon2d Mode = argon2d
	// Argon2i is data-independent.
	Argon2i Mode = argon2i
	// Argon2id is the hybrid and the recommended default.
	Argon2id Mode = argon2id
)

// ErrParams is wrapped by every error Derive returns for a parameter that is
// out of range or above the caller's Limits.
var ErrParams = errors.New("argon2: invalid parameters")

// Params are the cost parameters and the optional inputs of RFC 9106 section
// 3.1. Memory is in KiB. Secret is the optional key K and AssociatedData the
// optional data X; neither is reachable through Key or IDKey.
type Params struct {
	Time           uint32
	Memory         uint32
	Threads        uint8
	KeyLen         uint32
	Secret         []byte
	AssociatedData []byte
}

// Limits are the maxima Derive enforces. Every field is mandatory (zero is
// refused, never read as "no limit"), so a caller that forwards parameters
// from a PHC string or a volume header has to decide its bounds.
type Limits struct {
	MaxTime   uint32 // passes
	MaxMemory uint32 // KiB
	MaxKeyLen uint32 // bytes
}

// DefaultLimits are bounds for interactive and file-encryption use: 64
// passes, 4 GiB of memory, 1 KiB of output.
func DefaultLimits() Limits {
	return Limits{MaxTime: 64, MaxMemory: 4 << 20, MaxKeyLen: 1024}
}

// MinSalt is the shortest salt Derive accepts (RFC 9106 section 3.1: 8 bytes
// is the floor, 16 is recommended).
const MinSalt = 8

// Derive is the error-returning entry point: it checks every parameter
// against RFC 9106 section 3.1 and lim before allocating anything, and
// returns an error wrapping ErrParams instead of panicking or exhausting
// memory. The checks are: Time in [1, MaxTime]; Threads at least 1; Memory in
// [8*Threads, MaxMemory] and, on 32-bit targets, small enough to address;
// KeyLen in [4, MaxKeyLen]; len(salt) at least MinSalt; no input longer than
// 2^32-1 bytes. The output equals Key, IDKey and the reference for the same
// (valid) parameters.
func Derive(mode Mode, password, salt []byte, p Params, lim Limits) ([]byte, error) {
	if err := p.check(mode, password, salt, lim); err != nil {
		return nil, err
	}
	return deriveKey(int(mode), password, salt, p.Secret, p.AssociatedData, p.Time, p.Memory, p.Threads, p.KeyLen), nil
}

// Seams for the two bounds that cannot be reached by a real call on a 64-bit
// machine: the block array must be addressable (32-bit: make would panic) and
// the RFC length fields are 32 bits wide.
var (
	maxAddressableKiB = uint64(math.MaxInt) / 1024
	maxInputLen       = uint64(math.MaxUint32)
)

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrParams, fmt.Sprintf(format, a...))
}

func (p Params) check(mode Mode, password, salt []byte, lim Limits) error {
	// A zero field of lim is refused below, by the range check it zeroes.
	if mode > Argon2id {
		return refuse("unknown mode %d", mode)
	}
	if p.Time < 1 || p.Time > lim.MaxTime {
		return refuse("time %d outside [1, %d]", p.Time, lim.MaxTime)
	}
	if p.Threads < 1 {
		return refuse("threads must be at least 1")
	}
	if floor := 8 * uint32(p.Threads); p.Memory < floor || p.Memory > lim.MaxMemory {
		return refuse("memory %d KiB outside [%d, %d]", p.Memory, floor, lim.MaxMemory)
	}
	if uint64(p.Memory) > maxAddressableKiB {
		return refuse("memory %d KiB cannot be addressed on this platform", p.Memory)
	}
	if p.KeyLen < 4 || p.KeyLen > lim.MaxKeyLen {
		return refuse("key length %d outside [4, %d]", p.KeyLen, lim.MaxKeyLen)
	}
	if len(salt) < MinSalt {
		return refuse("salt is %d bytes, at least %d required", len(salt), MinSalt)
	}
	for _, in := range [...]struct {
		name string
		n    int
	}{{"password", len(password)}, {"salt", len(salt)}, {"secret", len(p.Secret)}, {"associated data", len(p.AssociatedData)}} {
		if uint64(in.n) > maxInputLen {
			return refuse("%s is longer than %d bytes", in.name, maxInputLen)
		}
	}
	return nil
}
