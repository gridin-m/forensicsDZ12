import pyshark
import matplotlib.pyplot as plt
from datetime import datetime


def analyze_dhcp(pcap_file):
    print("Форензика")

    # Читаем файл
    cap = pyshark.FileCapture(pcap_file)

    dhcp_packets = []
    start_time = None

    print(f"\nЧитаем дамп сети: {pcap_file}")

    for packet in cap:
        if hasattr(packet, 'dhcp'):
            # определяем тип DHCP пакета
            dhcp_type = "Unknown"
            if hasattr(packet.dhcp, 'option_dhcp'):
                type_map = {'1': 'Discover', '2': 'Offer', '3': 'Request', '5': 'ACK'}
                dhcp_type = type_map.get(packet.dhcp.option_dhcp, 'Unknown')

            # парсим время
            timestamp = packet.sniff_timestamp
            if 'T' in str(timestamp):
                dt = datetime.fromisoformat(str(timestamp).replace('Z', ''))
                time_seconds = dt.timestamp()
            else:
                time_seconds = float(timestamp)

            # запоминаем стартовое время
            if start_time is None:
                start_time = time_seconds

            # собираем информацию
            packet_info = {
                'number': packet.number,
                'time_abs': timestamp,
                'time_rel': time_seconds - start_time,
                'type': dhcp_type,
                'src_ip': packet.ip.src if hasattr(packet, 'ip') else '0.0.0.0',
                'dst_ip': packet.ip.dst if hasattr(packet, 'ip') else '255.255.255.255',
                'client_mac': packet.dhcp.chwaddr if hasattr(packet.dhcp, 'chwaddr') else
                (packet.eth.src if hasattr(packet, 'eth') else 'N/A'),
                'offered_ip': packet.dhcp.ip_your if hasattr(packet.dhcp, 'ip_your') else None
            }

            dhcp_packets.append(packet_info)

    cap.close()

    print(f"\nНайдено DHCP пакетов: {len(dhcp_packets)}")

    # находим DHCP сервер
    dhcp_server = None
    client_mac = None
    final_ip = None

    for p in dhcp_packets:
        if p['type'] == 'Offer' and p['src_ip'] != '0.0.0.0':
            dhcp_server = p['src_ip']
        if p['type'] == 'ACK' and p['offered_ip']:
            final_ip = p['offered_ip']
        if p['client_mac'] != 'N/A' and not client_mac:
            client_mac = p['client_mac']

    print(f"DHCP Сервер: {dhcp_server or 'Не обнаружен'}")
    print(f"MAC-адрес клиента: {client_mac or 'Не обнаружен'}")
    print(f"Выданный IP: {final_ip or 'Не обнаружен'}")

    # более детальная информация по пакетам
    for p in dhcp_packets:
        print(f"\nПакет #{p['number']}")
        print(f"   Тип: DHCP {p['type']}")
        print(f"   Время: {p['time_rel']:.3f} сек от начала")
        print(f"   От: {p['src_ip']}")
        print(f"   Кому: {p['dst_ip']}")
        print(f"   MAC клиента: {p['client_mac']}")
        if p['offered_ip']:
            print(f"   Предлагаемый IP: {p['offered_ip']}")

    # визуализация
    plt.figure(figsize=(10, 5))

    colors = {'Discover': 'blue', 'Offer': 'green', 'Request': 'orange', 'ACK': 'red'}

    for i, p in enumerate(dhcp_packets):
        color = colors.get(p['type'], 'gray')
        plt.scatter(p['time_rel'], i + 1, c=color, s=200, alpha=0.7)
        plt.text(p['time_rel'], i + 1.2, f"DHCP {p['type']}",
                 fontsize=9, ha='center', va='bottom')

    plt.xlabel('Время от начала захвата')
    plt.ylabel('Порядковый номер пакета')
    plt.title('DHCP-пакеты во времени')
    plt.grid(True, alpha=0.3)

    from matplotlib.patches import Patch
    legend_elements = [Patch(facecolor=colors[t], label=f'DHCP {t}')
                       for t in colors if t in [p['type'] for p in dhcp_packets]]
    plt.legend(handles=legend_elements)

    plt.tight_layout()
    plt.savefig('dhcp_analysis.png', dpi=150)
    print(f"График сохранён: dhcp_analysis.png")

    # также создадим текстовый отчёт
    with open('dhcp_artifacts.txt', 'w') as f:
        f.write(f"DHCP Server: {dhcp_server}\n")
        f.write(f"Client MAC: {client_mac}\n")
        f.write(f"Assigned IP: {final_ip}\n\n")
        for p in dhcp_packets:
            f.write(f"Packet #{p['number']}: DHCP {p['type']} - {p['src_ip']} -> {p['dst_ip']}\n")

    print("Отчёт сохранён в файле dhcp_artifacts.txt")

    # отображения графика
    plt.show()

    return dhcp_packets

packets = analyze_dhcp('dhcp.pcapng')