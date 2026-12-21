package tailnet

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"tailscale.com/ipn"
)

// encryptedStore is an ipn.StateStore kept in one AES-256-GCM encrypted file. The node key lives in it, so it never
// sits on disk in the clear; the key comes from the Android Keystore (via the app).
type encryptedStore struct {
	path string
	aead cipher.AEAD
	mu   sync.Mutex
	m    map[ipn.StateKey][]byte
}

const storeFile = "state.enc"

var storeAAD = []byte("resproxy-tailnet-state-v1")

func newEncryptedStore(dir string, key []byte) (*encryptedStore, error) {
	if len(key) != 32 {
		return nil, errors.New("tailnet: state key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &encryptedStore{path: filepath.Join(dir, storeFile), aead: aead, m: map[ipn.StateKey][]byte{}}
	// The file, else its copy (written after it, so one of them is whole whatever moment the app was killed at).
	m, err := s.load(s.path)
	if err == nil {
		s.m = m
		return s, nil
	}
	bm, berr := s.load(s.path + backupSuffix)
	switch {
	case berr == nil:
		// The copy opens with this key: the file itself is damaged. Go on from the copy and repair the file.
		s.m = bm
		s.save()
		return s, nil
	case errors.Is(err, os.ErrNotExist) && errors.Is(berr, os.ErrNotExist):
		return s, nil
	case errors.Is(err, errEmptyState) && (errors.Is(berr, os.ErrNotExist) || errors.Is(berr, errEmptyState)):
		// Cut off before anything was written (no copy yet): nothing to keep, the node logs in again.
		return s, nil
	case errors.Is(err, errUndecryptable) || errors.Is(berr, errUndecryptable):
		// Neither opens with this key: a different key (app data restored elsewhere, Keystore reset). Kept as it is
		// in case the right key comes back.
		return nil, errors.New("tailnet: can't decrypt the saved node state (log in again)")
	case errors.Is(err, os.ErrNotExist):
		return nil, berr
	}
	return nil, err
}

const backupSuffix = ".bak"

var (
	errEmptyState    = errors.New("tailnet: state file is empty")
	errUndecryptable = errors.New("tailnet: state file doesn't open with this key")
)

func (s *encryptedStore) load(path string) (map[ipn.StateKey][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errEmptyState
	}
	ns := s.aead.NonceSize()
	if len(raw) < ns {
		return nil, errUndecryptable
	}
	plain, err := s.aead.Open(nil, raw[:ns], raw[ns:], storeAAD)
	if err != nil {
		return nil, errUndecryptable
	}
	m := map[ipn.StateKey][]byte{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("tailnet: state file is damaged: %w", err)
	}
	return m, nil
}

func (s *encryptedStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return append([]byte(nil), v...), nil
}

func (s *encryptedStore) WriteState(id ipn.StateKey, bs []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bs == nil {
		delete(s.m, id)
	} else {
		s.m[id] = append([]byte(nil), bs...)
	}
	return s.save()
}

func (s *encryptedStore) save() error {
	plain, err := json.Marshal(s.m)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := crand.Read(nonce); err != nil {
		return err
	}
	out := s.aead.Seal(nonce, nonce, plain, storeAAD)
	if err := writeSynced(s.path, out); err != nil {
		return err
	}
	// The copy goes second: while the file is being replaced the copy is whole, and the other way round.
	return writeSynced(s.path+backupSuffix, out)
}

// writeSynced replaces path atomically: a temporary file, synced, renamed over it, the folder synced.
func writeSynced(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
