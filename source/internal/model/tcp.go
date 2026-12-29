package model

// TCPProof never leaves the local reader. Position is the pre-I/O byte
// position in each direction, independent of capture length and FD number.
type TCPProof struct {
	Cookie     uint64
	Position   [2]uint64
	Generation uint32
	Bytes      uint32
	Present    bool
	Ambiguous  bool
}
