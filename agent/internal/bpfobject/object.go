package bpfobject

import (
	"bytes"
	_ "embed"

	"github.com/cilium/ebpf"
)

//go:embed tcp_unified.bpf.o
var object []byte

func LoadSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(
		bytes.NewReader(object),
	)
}
