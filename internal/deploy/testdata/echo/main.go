// Command echo plays the services of a test network: it answers on TCP and UDP with the name it got
// and what it received, and as a DNS server it answers every question with one address.
//
//	echo <name> <address:port> [<address of every name>]
//	echo ask <tcp|udp> <address:port>
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	if os.Args[1] == "ask" {
		ask(os.Args[2], os.Args[3])
		return
	}
	name, address := os.Args[1], os.Args[2]
	if len(os.Args) > 3 {
		go dns(net.ParseIP(os.Args[3]).To4())
	}
	packets, err := net.ListenPacket("udp4", address)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				log.Fatal(err)
			}
			_, _ = packets.WriteTo([]byte(name+" "+string(buf[:n])), from)
		}
	}()
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			buf := make([]byte, 2048)
			n, err := conn.Read(buf)
			if err == nil {
				_, _ = conn.Write([]byte(name + " " + string(buf[:n])))
			}
		}()
	}
}

// ask prints the answer of an address. The question is the greeting of HTTP/2, so that the management
// interface of Xray answers too.
func ask(network, address string) {
	conn, err := net.DialTimeout(network, address, 3*time.Second)
	if err != nil {
		fmt.Println("no answer:", err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if n == 0 {
		if err == io.EOF {
			err = fmt.Errorf("closed")
		}
		fmt.Println("no answer:", err)
		return
	}
	fmt.Printf("answer: %q\n", buf[:n])
}

func dns(address net.IP) {
	conn, err := net.ListenPacket("udp4", ":53")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		if n < 17 {
			continue
		}
		// The question ends after its name, type and class.
		end := 12
		for end < n && buf[end] != 0 {
			end += int(buf[end]) + 1
		}
		end += 5
		if end > n {
			continue
		}
		reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
		if buf[end-3] == 1 { // an A record
			reply[7] = 1
			reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			reply = append(reply, address...)
		}
		_, _ = conn.WriteTo(reply, from)
	}
}
