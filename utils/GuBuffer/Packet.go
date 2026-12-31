package GuBuffer

import (
	util "GuMiniChat/utils"
	"bytes"
)

func NewGuPacket() (p *GuPacket) {
	p = new(GuPacket)
	p.w = new(bytes.Buffer)
	return
}

// NewGuPacketFun 仿Mirai,这种还挺好用的
func NewGuPacketFun(fun GuPackFun) []byte {
	pack := NewGuPacket()
	if fun != nil {
		fun(pack)
	}
	return pack.GetAll()
}

func (p *GuPacket) Reset() {
	p.w = new(bytes.Buffer)
}

func (p *GuPacket) JmpHead() {
	p.tmp = p.w.Bytes()
	p.w.Reset()
}

//func (p *GuPacket) SetHex(hex string) {
//	p.SetBytes(util.HexToBin(hex))
//}

func (p *GuPacket) SetBytes(bin []byte) *GuPacket {
	p.w.Write(bin)
	return p
}

func (p *GuPacket) SetToken(bin []byte) *GuPacket {
	p.SetUint16(uint16(len(bin)))
	p.w.Write(bin)
	return p
}

func (p *GuPacket) SetTokenInt32Len(bin []byte) *GuPacket {
	p.SetUint32(uint32(len(bin)))
	p.w.Write(bin)
	return p
}

func (p *GuPacket) SetSToken(bin string) *GuPacket {
	p.SetUint16(uint16(len(bin)))
	p.w.WriteString(bin)
	return p
}

func (p *GuPacket) SetString(bin string) *GuPacket {
	p.w.WriteString(bin)
	return p
}

func (p *GuPacket) SetTlv(t *Tlv) *GuPacket {
	p.SetUint16(uint16(t.Tag))
	p.SetUint16(uint16(len(t.Value)))
	p.w.Write(t.Value)
	return p
}

func (p *GuPacket) SetUint8(i uint8) *GuPacket {
	p.w.WriteByte(i)
	return p
}

func (p *GuPacket) SetUint16(i uint16) *GuPacket {
	p.w.Write([]byte{(byte)(i >> 8), (byte)(i >> 0)})
	return p
}

// SetUint16LE 小端序写入 uint16，MMTLS hello 内的版本字段使用该布局。
func (p *GuPacket) SetUint16LE(i uint16) *GuPacket {
	p.w.Write([]byte{(byte)(i >> 0), (byte)(i >> 8)})
	return p
}

func (p *GuPacket) SetUint32(i uint32) *GuPacket {
	p.w.Write([]byte{(byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)(i >> 0)})
	return p
}

func (p *GuPacket) SetUint64(i uint64) *GuPacket {
	p.w.Write([]byte{(byte)(i >> 56), (byte)(i >> 48), (byte)(i >> 40), (byte)(i >> 32), (byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)(i >> 0)})
	return p
}

// SetLitTlv 一种Type只有8bit的tlv结构
func (p *GuPacket) SetLitTlv(Type uint8, Val []byte) *GuPacket {
	p.w.WriteByte(Type)
	p.SetToken(Val)
	return p
}

// SetLitTlvS 一种Type只有8bit的tlv结构
func (p *GuPacket) SetLitTlvS(Type uint8, Val string) *GuPacket {
	p.w.WriteByte(Type)
	p.SetSToken(Val)
	return p
}

func (p *GuPacket) GetAll() (bin []byte) {
	if p.tmp != nil {
		p.w.Write(p.tmp)
		p.tmp = nil
	}
	bin = p.w.Bytes()
	return
}

func (p *GuPacket) GetHex() string {
	return util.BinToHex(p.GetAll())
}

/**/
func (p *GuPacket) ToTlv(t uint16) (bin []byte) {
	bin = p.GetAll()
	p.Reset()
	p.SetUint16(t)
	p.SetUint16(uint16(len(bin)))
	p.w.Write(bin)
	return p.GetAll()
}
