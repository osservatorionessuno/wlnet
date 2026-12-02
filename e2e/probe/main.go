//go:build linux

// Command probe sends and receives the e2e tests' datagrams.
//
//	probe send TECH SRC DST SPORT DPORT TAG [DEV MAC]
//	probe recv ADDR PORT
//	probe hold
//
// send prints one word: sent, option-refused, bind-refused, kernel-refused
// (EINVAL) or send-refused (EPERM from an IP hook, ENOBUFS from netdev
// egress). TECH is bind, freebind, raw (IPV6_HDRINCL), packet (AF_PACKET
// on DEV, to MAC), mislabelled or vlan (a whole Ethernet frame hiding its
// IPv6). recv prints "TAG SRC" for every datagram. hold does nothing
// until killed: a lab's Docker container runs it.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	ipv6Freebind = 78
	ipv6Hdrincl  = 36
	ethIPv6      = 0x86dd
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: probe send|recv|hold ...")
	}
	switch os.Args[1] {
	case "send":
		if len(os.Args) < 8 {
			fail("usage: probe send TECH SRC DST SPORT DPORT TAG [DEV MAC]")
		}
		fmt.Println(send(os.Args[2:]))
	case "recv":
		if len(os.Args) < 4 {
			fail("usage: probe recv ADDR PORT")
		}
		recv(os.Args[2], os.Args[3])
	case "hold":
		for {
			time.Sleep(time.Hour)
		}
	default:
		fail("unknown command " + os.Args[1])
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "probe:", msg)
	os.Exit(2)
}

func send(a []string) string {
	tech := a[0]
	src, dst := netip.MustParseAddr(a[1]), netip.MustParseAddr(a[2])
	sport, _ := strconv.Atoi(a[3])
	dport, _ := strconv.Atoi(a[4])
	tag := []byte(a[5])

	switch tech {
	case "bind", "freebind":
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
		if err != nil {
			return "error:" + err.Error()
		}
		if tech == "freebind" {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6Freebind, 1); err != nil {
				return "option-refused"
			}
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet6{Port: sport, Addr: src.As16()}); err != nil {
			return "bind-refused"
		}
		return verdict(syscall.Sendto(fd, tag, 0, &syscall.SockaddrInet6{Port: dport, Addr: dst.As16()}))
	case "raw":
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_UDP)
		if err != nil {
			return "error:" + err.Error()
		}
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6Hdrincl, 1); err != nil {
			return "option-refused"
		}
		return verdict(syscall.Sendto(fd, packet(src, dst, sport, dport, tag), 0, &syscall.SockaddrInet6{Addr: dst.As16()}))
	case "packet", "mislabelled", "vlan":
		if len(a) < 8 {
			fail(tech + " needs DEV MAC")
		}
		ifi, err := net.InterfaceByName(a[6])
		if err != nil {
			return "error:" + err.Error()
		}
		mac, err := net.ParseMAC(a[7])
		if err != nil {
			return "error:" + err.Error()
		}
		pkt := packet(src, dst, sport, dport, tag)
		if tech == "packet" {
			fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons(ethIPv6)))
			if err != nil {
				return "error:" + err.Error()
			}
			sa := &syscall.SockaddrLinklayer{Protocol: htons(ethIPv6), Ifindex: ifi.Index, Halen: 6}
			copy(sa.Addr[:], mac)
			return verdict(syscall.Sendto(fd, pkt, 0, sa))
		}
		// An Ethernet frame hiding its IPv6: IPv4 socket, or 802.1Q tag.
		proto := uint16(0x0800)
		var vlan []byte
		if tech == "vlan" {
			proto, vlan = 0, []byte{0x81, 0x00, 0x00, 0x00}
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(proto)))
		if err != nil {
			return "error:" + err.Error()
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index}); err != nil {
			return "error:" + err.Error()
		}
		frame := append(append(append(append([]byte{}, mac...), ifi.HardwareAddr...), vlan...), 0x86, 0xdd)
		_, err = syscall.Write(fd, append(frame, pkt...))
		return verdict(err)
	}
	fail("unknown technique " + tech)
	return ""
}

func verdict(err error) string {
	switch {
	case err == nil:
		return "sent"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.ENOBUFS):
		return "send-refused"
	case errors.Is(err, syscall.EINVAL):
		return "kernel-refused"
	}
	return "error:" + err.Error()
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// packet is a whole IPv6 packet carrying one UDP datagram.
func packet(src, dst netip.Addr, sport, dport int, payload []byte) []byte {
	n := 8 + len(payload)
	udp := make([]byte, n)
	binary.BigEndian.PutUint16(udp[0:], uint16(sport))
	binary.BigEndian.PutUint16(udp[2:], uint16(dport))
	binary.BigEndian.PutUint16(udp[4:], uint16(n))
	copy(udp[8:], payload)
	s, d := src.As16(), dst.As16()
	pseudo := append(append(append([]byte{}, s[:]...), d[:]...), 0, 0, byte(n>>8), byte(n), 0, 0, 0, 17)
	c := checksum(append(pseudo, udp...))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], c)
	h := make([]byte, 40)
	h[0] = 6 << 4
	binary.BigEndian.PutUint16(h[4:], uint16(n))
	h[6], h[7] = 17, 64
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, udp...)
}

func checksum(b []byte) uint16 {
	if len(b)%2 == 1 {
		b = append(b, 0)
	}
	var s uint32
	for i := 0; i < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func recv(addr, port string) {
	c, err := net.ListenPacket("udp6", net.JoinHostPort(addr, port))
	if err != nil {
		fail(err.Error())
	}
	buf := make([]byte, 256)
	for {
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			fail(err.Error())
		}
		host, _, _ := net.SplitHostPort(peer.String())
		fmt.Printf("%s %s\n", buf[:n], host)
	}
}
