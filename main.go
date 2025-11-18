package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var (
	snapshotLen int32         = 65536
	promiscuous bool          = true
	timeout     time.Duration = -1 * time.Second
	handle      *pcap.Handle
	err         error
)

func main() {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatal(err)
	}

	if len(devices) == 0 {
		log.Fatal("Nenhum dispositivo de rede encontrado.")
	}

	fmt.Println("Dispositivos de rede disponíveis:")
	for i, device := range devices {
		fmt.Printf("%d. %s", i+1, device.Name)
		if device.Description != "" {
			fmt.Printf(" (%s)", device.Description)
		}
		fmt.Println()
	}
	fmt.Println("-------------------------------------")
	fmt.Print("Escolha o número do dispositivo: ")

	reader := bufio.NewReader(os.Stdin)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	choice, err := strconv.Atoi(input)
	if err != nil {
		log.Fatalf("Entrada inválida '%s'. Por favor, insira um número.", input)
	}

	if choice < 1 || choice > len(devices) {
		log.Fatalf("Escolha inválida. '%d' está fora do intervalo (1-%d).", choice, len(devices))
	}

	deviceName := devices[choice-1].Name

	fmt.Printf("\nIniciando captura na interface: %s\n", deviceName)

	handle, err = pcap.OpenLive(deviceName, snapshotLen, promiscuous, timeout)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	var filter string = "tcp or udp"
	err = handle.SetBPFFilter(filter)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Aplicando filtro BPF: %s\n", filter)

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	fmt.Println("Aguardando pacotes...")
	for packet := range packetSource.Packets() {
		printPacketInfo(packet)
	}
}

func printPacketInfo(packet gopacket.Packet) {
	var ipSrc, ipDst string
	var ipProtocol layers.IPProtocol

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv4)
		ipSrc = ip.SrcIP.String()
		ipDst = ip.DstIP.String()
		ipProtocol = ip.Protocol
	} else {
		ip6Layer := packet.Layer(layers.LayerTypeIPv6)
		if ip6Layer != nil {
			ip6, _ := ip6Layer.(*layers.IPv6)
			ipSrc = ip6.SrcIP.String()
			ipDst = ip6.DstIP.String()
			ipProtocol = ip6.NextHeader
		} else {
			return
		}
	}

	if ipProtocol == layers.IPProtocolTCP {
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)

			fmt.Printf("[TCP] %s:%s -> %s:%s\n",
				ipSrc, tcp.SrcPort,
				ipDst, tcp.DstPort,
			)
		}
	} else if ipProtocol == layers.IPProtocolUDP {
		udpLayer := packet.Layer(layers.LayerTypeUDP)
		if udpLayer != nil {
			udp, _ := udpLayer.(*layers.UDP)

			fmt.Printf("[UDP] %s:%s -> %s:%s\n",
				ipSrc, udp.SrcPort,
				ipDst, udp.DstPort,
			)
		}
	}
}
