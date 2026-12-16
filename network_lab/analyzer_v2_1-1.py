import threading
import time
import customtkinter as ctk
from scapy.all import sniff, get_if_list, IP, IPv6, UDP, Raw

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("green")


class NetworkAnalyzerV21(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Network Traffic Analyzer V2.1")
        self.geometry("900x620")
        self.resizable(False, False)

        self.sniffing = False
        self.packet_count = 0
        self.last_time = None

        title = ctk.CTkLabel(
            self, text="NETWORK TRAFFIC ANALYZER V2.1",
            font=ctk.CTkFont(size=24, weight="bold")
        )
        title.pack(pady=(18, 10))

        controls = ctk.CTkFrame(self)
        controls.pack(fill="x", padx=20, pady=10)

        ctk.CTkLabel(controls, text="Interface:").grid(
            row=0, column=0, padx=(15, 8), pady=15
        )

        interfaces = get_if_list() or [""]
        self.interface_box = ctk.CTkComboBox(
            controls, values=interfaces, width=430
        )
        self.interface_box.grid(row=0, column=1, padx=8, pady=15)

        preferred = next(
            (x for x in interfaces
             if "loopback" in x.lower() or "npcap" in x.lower()),
            interfaces[0]
        )
        self.interface_box.set(preferred)

        ctk.CTkLabel(controls, text="UDP Port:").grid(
            row=0, column=2, padx=(15, 8), pady=15
        )

        self.port_entry = ctk.CTkEntry(controls, width=100)
        self.port_entry.insert(0, "9999")
        self.port_entry.grid(row=0, column=3, padx=8, pady=15)

        self.capture_btn = ctk.CTkButton(
            controls, text="START CAPTURE",
            command=self.toggle_capture, width=160
        )
        self.capture_btn.grid(row=0, column=4, padx=15, pady=15)

        self.clear_btn = ctk.CTkButton(
            controls, text="CLEAR", command=self.clear_output, width=100
        )
        self.clear_btn.grid(row=0, column=5, padx=(0, 15), pady=15)

        self.status_label = ctk.CTkLabel(
            self, text="Status: Ready", anchor="w"
        )
        self.status_label.pack(fill="x", padx=25, pady=5)

        self.output = ctk.CTkTextbox(self, width=850, height=450)
        self.output.pack(padx=20, pady=(5, 20), fill="both", expand=True)

        self.write(
            "Packet | Source              | Destination         | Proto | Length | Delta\n"
            + "-" * 86
        )

        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def write(self, text):
        self.after(0, self._write_now, text)

    def _write_now(self, text):
        self.output.configure(state="normal")
        self.output.insert("end", text + "\n")
        self.output.see("end")
        self.output.configure(state="disabled")

    def clear_output(self):
        self.packet_count = 0
        self.last_time = None
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert(
            "end",
            "Packet | Source              | Destination         | Proto | Length | Delta\n"
            + "-" * 86 + "\n"
        )
        self.output.configure(state="disabled")

    def toggle_capture(self):
        if self.sniffing:
            self.stop_capture()
        else:
            self.start_capture()

    def start_capture(self):
        try:
            port = int(self.port_entry.get().strip())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            self.status_label.configure(text="Status: Invalid UDP port")
            return

        interface = self.interface_box.get().strip()
        if not interface:
            self.status_label.configure(text="Status: Select an interface")
            return

        self.sniffing = True
        self.capture_btn.configure(text="STOP CAPTURE")
        self.interface_box.configure(state="disabled")
        self.port_entry.configure(state="disabled")
        self.status_label.configure(
            text=f"Status: Capturing on [{interface}] | UDP/{port}"
        )

        threading.Thread(
            target=self.capture_packets,
            args=(interface, port),
            daemon=True
        ).start()

    def stop_capture(self):
        self.sniffing = False
        self.capture_btn.configure(text="START CAPTURE")
        self.interface_box.configure(state="normal")
        self.port_entry.configure(state="normal")
        self.status_label.configure(text="Status: Stopped")
        self.write("[STOP] Capture stopped.")

    def capture_packets(self, interface, port):
        try:
            while self.sniffing:
                sniff(
                    iface=interface,
                    filter=f"udp port {port}",
                    timeout=1,
                    store=False,
                    prn=self.packet_callback
                )
        except Exception as e:
            self.write(f"[ERROR] Capture failed: {e}")
            self.after(0, self.stop_capture)

    def packet_callback(self, packet):
        if not self.sniffing:
            return

        now = time.perf_counter()
        delta = "-" if self.last_time is None else f"{(now-self.last_time)*1000:.2f} ms"
        self.last_time = now
        self.packet_count += 1

        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            src, dst = "?", "?"

        length = len(packet)

        self.write(
            f"{self.packet_count:6d} | {src:<19} | {dst:<19} | "
            f"UDP   | {length:6d} | {delta}"
        )

        if Raw in packet:
            payload = bytes(packet[Raw].load)
            self.write(
                f"       Payload ({len(payload)} bytes): "
                f"{payload[:32].hex(' ')}"
            )

    def on_close(self):
        self.sniffing = False
        self.destroy()


if __name__ == "__main__":
    NetworkAnalyzerV21().mainloop()
