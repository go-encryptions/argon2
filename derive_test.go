package argon2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	xargon "golang.org/x/crypto/argon2"
)

// RFC 9106 section 5 test vectors: password 32x01, salt 16x02, secret 8x03,
// associated data 12x04, t=3, m=32 KiB, p=4, 32-byte tag.
func TestRFC9106VectorsWithSecretAndData(t *testing.T) {
	p := Params{Time: 3, Memory: 32, Threads: 4, KeyLen: 32,
		Secret: bytes.Repeat([]byte{3}, 8), AssociatedData: bytes.Repeat([]byte{4}, 12)}
	pw, salt := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	for _, v := range []struct {
		name string
		mode Mode
		tag  string
	}{
		{"argon2d", Argon2d, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
		{"argon2i", Argon2i, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
		{"argon2id", Argon2id, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
	} {
		got, err := Derive(v.mode, pw, salt, p, DefaultLimits())
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if hex.EncodeToString(got) != v.tag {
			t.Errorf("%s: tag %x, want %s", v.name, got, v.tag)
		}
	}
}

func TestDeriveMatchesKeyAndReference(t *testing.T) {
	pw, salt := []byte("password"), []byte("somesalt16bytes!")
	p := Params{Time: 2, Memory: 64, Threads: 2, KeyLen: 24}
	lim := DefaultLimits()
	id, err := Derive(Argon2id, pw, salt, p, lim)
	if err != nil {
		t.Fatal(err)
	}
	if want := IDKey(pw, salt, 2, 64, 2, 24); !bytes.Equal(id, want) {
		t.Errorf("Derive(Argon2id) != IDKey")
	}
	if want := xargon.IDKey(pw, salt, 2, 64, 2, 24); !bytes.Equal(id, want) {
		t.Errorf("Derive(Argon2id) != x/crypto IDKey")
	}
	i, err := Derive(Argon2i, pw, salt, p, lim)
	if err != nil {
		t.Fatal(err)
	}
	if want := xargon.Key(pw, salt, 2, 64, 2, 24); !bytes.Equal(i, want) {
		t.Errorf("Derive(Argon2i) != x/crypto Key")
	}
}

func TestDeriveRefusesBadParameters(t *testing.T) {
	good := Params{Time: 1, Memory: 64, Threads: 2, KeyLen: 32}
	salt := bytes.Repeat([]byte{7}, 16)
	lim := Limits{MaxTime: 4, MaxMemory: 1024, MaxKeyLen: 64}
	if _, err := Derive(Argon2id, nil, salt, good, lim); err != nil {
		t.Fatalf("the base case must pass: %v", err)
	}
	// Both sides of every bound.
	pass := func(name string, mode Mode, salt []byte, mod func(*Params), lim Limits) {
		p := good
		mod(&p)
		if _, err := Derive(mode, nil, salt, p, lim); err != nil {
			t.Errorf("%s: want success, got %v", name, err)
		}
	}
	fail := func(name string, mode Mode, salt []byte, mod func(*Params), lim Limits) {
		p := good
		mod(&p)
		k, err := Derive(mode, nil, salt, p, lim)
		if !errors.Is(err, ErrParams) || k != nil {
			t.Errorf("%s: want ErrParams and nil key, got %v, %x", name, err, k)
		}
	}
	nop := func(*Params) {}
	pass("time at max", Argon2id, salt, func(p *Params) { p.Time = 4 }, lim)
	fail("time zero", Argon2id, salt, func(p *Params) { p.Time = 0 }, lim)
	fail("time over max", Argon2id, salt, func(p *Params) { p.Time = 5 }, lim)
	fail("threads zero", Argon2id, salt, func(p *Params) { p.Threads = 0 }, lim)
	pass("memory at 8*threads", Argon2id, salt, func(p *Params) { p.Memory = 16 }, lim)
	fail("memory under 8*threads", Argon2id, salt, func(p *Params) { p.Memory = 15 }, lim)
	pass("memory at max", Argon2id, salt, func(p *Params) { p.Memory = 1024 }, lim)
	fail("memory over max", Argon2id, salt, func(p *Params) { p.Memory = 1025 }, lim)
	pass("keylen at min", Argon2id, salt, func(p *Params) { p.KeyLen = 4 }, lim)
	fail("keylen under min", Argon2id, salt, func(p *Params) { p.KeyLen = 3 }, lim)
	pass("keylen at max", Argon2id, salt, func(p *Params) { p.KeyLen = 64 }, lim)
	fail("keylen over max", Argon2id, salt, func(p *Params) { p.KeyLen = 65 }, lim)
	pass("salt at min", Argon2id, salt[:MinSalt], nop, lim)
	fail("salt under min", Argon2id, salt[:MinSalt-1], nop, lim)
	pass("mode d", Argon2d, salt, nop, lim)
	fail("unknown mode", Argon2id+1, salt, nop, lim)
	fail("unset MaxTime", Argon2id, salt, nop, Limits{MaxMemory: 1024, MaxKeyLen: 64})
	fail("unset MaxMemory", Argon2id, salt, nop, Limits{MaxTime: 4, MaxKeyLen: 64})
	fail("unset MaxKeyLen", Argon2id, salt, nop, Limits{MaxTime: 4, MaxMemory: 1024})
}

func TestDeriveAddressabilityAndInputLengthSeams(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, 16)
	p := Params{Time: 1, Memory: 64, Threads: 1, KeyLen: 32}
	lim := DefaultLimits()
	defer func(a, b uint64) { maxAddressableKiB, maxInputLen = a, b }(maxAddressableKiB, maxInputLen)

	maxAddressableKiB = 64
	if _, err := Derive(Argon2id, nil, salt, p, lim); err != nil {
		t.Errorf("memory at the addressable bound: %v", err)
	}
	maxAddressableKiB = 63
	if _, err := Derive(Argon2id, nil, salt, p, lim); !errors.Is(err, ErrParams) {
		t.Errorf("memory over the addressable bound: err = %v", err)
	}
	maxAddressableKiB = 64

	maxInputLen = 16 // the salt itself is 16 bytes
	if _, err := Derive(Argon2id, make([]byte, 16), salt, p, lim); err != nil {
		t.Errorf("input at the length bound: %v", err)
	}
	for name, mod := range map[string]func(*Params) ([]byte, []byte){
		"password": func(*Params) ([]byte, []byte) { return make([]byte, 17), salt },
		"salt":     func(*Params) ([]byte, []byte) { return nil, make([]byte, 17) },
		"secret":   func(p *Params) ([]byte, []byte) { p.Secret = make([]byte, 17); return nil, salt },
		"data":     func(p *Params) ([]byte, []byte) { p.AssociatedData = make([]byte, 17); return nil, salt },
	} {
		q := p
		pw, s := mod(&q)
		if _, err := Derive(Argon2id, pw, s, q, lim); !errors.Is(err, ErrParams) {
			t.Errorf("%s over the length bound: err = %v", name, err)
		}
	}
}

// A parameter set that would ask for about 4 TiB is refused before any
// allocation; the bomb is measured by the allocation count, not by the
// error alone.
func TestDeriveMemoryBombRefusedWithoutAllocating(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, 16)
	p := Params{Time: 1 << 31, Memory: 1<<32 - 1, Threads: 255, KeyLen: 1<<32 - 1}
	allocs := testing.AllocsPerRun(5, func() {
		if _, err := Derive(Argon2id, nil, salt, p, DefaultLimits()); !errors.Is(err, ErrParams) {
			t.Fatalf("err = %v, want ErrParams", err)
		}
	})
	if allocs > 8 {
		t.Errorf("a refused call allocated %v times", allocs)
	}
}

func FuzzDerive(f *testing.F) {
	f.Add([]byte("password"), []byte("somesalt16bytes!"), uint32(1), uint32(8), uint8(1), uint32(4), uint8(2))
	f.Add([]byte{}, []byte("12345678"), uint32(2), uint32(32), uint8(2), uint32(32), uint8(0))
	lim := Limits{MaxTime: 3, MaxMemory: 64, MaxKeyLen: 64}
	f.Fuzz(func(t *testing.T, pw, salt []byte, time, memory uint32, threads uint8, keyLen uint32, mode uint8) {
		key, err := Derive(Mode(mode), pw, salt, Params{Time: time, Memory: memory, Threads: threads, KeyLen: keyLen}, lim)
		if err != nil {
			if !errors.Is(err, ErrParams) || key != nil {
				t.Fatalf("refusal is not ErrParams or returned a key: %v", err)
			}
			return
		}
		if uint32(len(key)) != keyLen {
			t.Fatalf("len(key) = %d, want %d", len(key), keyLen)
		}
		switch Mode(mode) {
		case Argon2id:
			if !bytes.Equal(key, xargon.IDKey(pw, salt, time, memory, threads, keyLen)) {
				t.Fatal("differs from x/crypto IDKey")
			}
		case Argon2i:
			if !bytes.Equal(key, xargon.Key(pw, salt, time, memory, threads, keyLen)) {
				t.Fatal("differs from x/crypto Key")
			}
		}
	})
}
