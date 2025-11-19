import re
from scapy.all import (
    IP, TCP, RandShort,
    sr1, send,
    get_if_list
)

try:
    from scapy.arch.windows import get_windows_if_list
    HAS_WIN_IFACES = True
except ImportError:
    HAS_WIN_IFACES = False

from scapy.config import conf

# ==============================
# CONFIGURACIÓN DEL LABORATORIO
# ==============================

# IP y puerto del servidor de prueba
# Ejemplos:
#   - Flask:  server_ip = "192.168.1.37", server_port = 5000
#   - IIS:    server_ip = "192.168.1.37", server_port = 80
server_ip = "192.168.1.254"
server_port = 80

# Puerto de origen (cliente)
# - Si SOURCE_PORT = None → se usa un puerto aleatorio (ephemeral)
# - Si SOURCE_PORT = 40000 → se usa siempre el puerto 40000 como origen
SOURCE_PORT = 45000   # cámbialo a un entero si quieres fijar el puerto de origen


# - utiliza en WireShark el filtro: ip.addr == "source server" && tcp.port == #destination port" para poder ver toda la comunicación. 

def construir_tabla_interfaces():
    """
    En Windows:
      - Usa get_if_list para tener los nombres internos de las interfaces
      - Usa get_windows_if_list para mostrar nombres 'bonitos' (Wi-Fi, Ethernet, etc.)

    En otros sistemas:
      - Solo devuelve la lista de interfaces como la da get_if_list.
    """
    npf_ifaces = get_if_list()
    entries = []

    if HAS_WIN_IFACES:
        win_ifaces = get_windows_if_list()

        for npf in npf_ifaces:
            # Extraer el GUID de la cadena interna de la interfaz
            m = re.search(r"\{([0-9A-Fa-f\-]+)\}", npf)
            guid = m.group(1).lower() if m else None

            friendly_name = None
            description = None
            mac = None

            for w in win_ifaces:
                w_guid = (w.get("guid") or "").strip("{}").lower()
                if guid and w_guid == guid:
                    friendly_name = w.get("name") or w.get("description")
                    description = w.get("description")
                    mac = w.get("mac")
                    break

            entries.append({
                "npf": npf,
                "friendly": friendly_name or npf,
                "description": description,
                "mac": mac,
            })
    else:
        for npf in npf_ifaces:
            entries.append({
                "npf": npf,
                "friendly": npf,
                "description": None,
                "mac": None,
            })

    return entries


def seleccionar_interfaz() -> str:
    """
    Muestra las interfaces disponibles y permite elegir una.
    Devuelve el nombre interno de interfaz que Scapy necesita.
    """
    entries = construir_tabla_interfaces()

    print("========================================")
    print("     INTERFACES DISPONIBLES (SCAPY)     ")
    print("========================================")
    for idx, e in enumerate(entries):
        linea = f"[{idx}] {e['friendly']}"
        if e["description"]:
            linea += f" — {e['description']}"
        if e["mac"]:
            linea += f"  (MAC: {e['mac']})"
        print("  " + linea)
    print("========================================")

    while True:
        opcion = input("Selecciona el número de la interfaz a usar: ")
        try:
            idx = int(opcion)
        except ValueError:
            print("❌ Entrada no válida. Escribe solo el número de la interfaz.")
            continue

        if 0 <= idx < len(entries):
            seleccionada = entries[idx]["npf"]
            print(f"\n✅ Interfaz seleccionada: {seleccionada}\n")
            return seleccionada
        else:
            print("❌ Número fuera de rango. Intenta de nuevo.")


def main():
    print("========================================")
    print("      DEMO 3-WAY HANDSHAKE CON SCAPY    ")
    print("========================================\n")

    iface = seleccionar_interfaz()

    # Hacemos que Scapy use esa interfaz por defecto
    conf.iface = iface

    # Definir puerto de origen
    if SOURCE_PORT is None:
        sport = RandShort()
    else:
        sport = int(SOURCE_PORT)

    # Construimos capa IP/TCP (solo capa 3, el SO se encarga de MAC/ARP)
    ip = IP(dst=server_ip)
    syn = TCP(
        dport=server_port,
        sport=sport,
        flags="S",
        seq=1000,   # SEQ inicial fijo para fines didácticos
    )

    print("[1] Enviando SYN  ➜")
    print(f"    Cliente  → Servidor: {server_ip}:{server_port}")
    print(f"    SPORT (cliente) = {syn.sport}")
    print(f"    SEQ   (cliente) = {syn.seq}")
    print("    (Las MAC origen/destino se observan en Wireshark)\n")

    # Enviar SYN y esperar SYN-ACK
    syn_ack = sr1(ip / syn, timeout=3, verbose=0)

    if not syn_ack:
        print("❌ No hubo respuesta del servidor (timeout, puerto cerrado o firewall)\n")
        print("   Verifica:")
        print(f"   - ping {server_ip}")
        print(f"   - Que hay algo escuchando en el puerto {server_port}")
        print("   - Que el firewall permite conexiones a ese puerto\n")
        return

    server_seq = syn_ack[TCP].seq
    server_ack = syn_ack[TCP].ack

    print("[2] Recibido SYN-ACK  ⬅")
    print("    Servidor → Cliente")
    print(f"    SEQ   (servidor) = {server_seq}")
    print(f"    ACK   (servidor) = {server_ack}\n")

    # Construimos ACK final
    ack = TCP(
        dport=server_port,
        sport=syn.sport,
        flags="A",
        seq=server_ack,       # el cliente continúa desde lo que el servidor confirmó
        ack=server_seq + 1,   # confirmamos el SEQ del servidor + 1
    )

    send(ip / ack, verbose=0)

    print("[3] Enviando ACK  ➜")
    print("    Cliente → Servidor")
    print(f"    SEQ   (cliente) = {ack.seq}")
    print(f"    ACK   (cliente) = {ack.ack}\n")

    print("✅  3-WAY HANDSHAKE COMPLETO")
    print("👉 Observa en Wireshark las MAC origen/destino y las flags SYN / SYN-ACK / ACK.")
    print("========================================\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario.\n")
