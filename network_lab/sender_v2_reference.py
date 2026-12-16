import hashlib, os, socket, struct, threading
import customtkinter as ctk
from tkinter import filedialog, messagebox
from .crypto_utils import encrypt_chunk
from .protocol import Packet, build_packet, aad_for
from .config import APP_NAME, DEFAULT_PORT, CHUNK_SIZE

class SenderV2(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME + " | Sender")
        self.geometry("760x650")
        self.resizable(False, False)
        self.path = None

        ctk.CTkLabel(self, text="SECURE FILE SENDER V2",
                     font=("Arial", 28, "bold")).pack(pady=(22, 6))
        ctk.CTkLabel(self, text="Authenticated UDP file-transfer laboratory",
                     font=("Arial", 14)).pack(pady=(0, 18))

        self.file_label = ctk.CTkLabel(self, text="No file selected")
        self.file_label.pack()
        ctk.CTkButton(self, text="Choose File", command=self.choose_file).pack(pady=8)

        self.ip = ctk.CTkEntry(self, width=500, placeholder_text="Destination IP")
        self.ip.insert(0, "127.0.0.1"); self.ip.pack(pady=7)
        self.port = ctk.CTkEntry(self, width=500, placeholder_text="UDP Port")
        self.port.insert(0, str(DEFAULT_PORT)); self.port.pack(pady=7)
        self.password = ctk.CTkEntry(self, width=500, placeholder_text="Password", show="*")
        self.password.pack(pady=7)

        self.progress = ctk.CTkProgressBar(self, width=620)
        self.progress.set(0); self.progress.pack(pady=18)

        self.stats = ctk.CTkLabel(self, text="Ready")
        self.stats.pack(pady=4)

        self.logbox = ctk.CTkTextbox(self, width=680, height=220)
        self.logbox.pack(pady=12); self.logbox.configure(state="disabled")

        ctk.CTkButton(self, text="SEND FILE", height=48,
                      command=self.start).pack(pady=8)

    def log(self, msg):
        self.after(0, lambda: self._log(msg))
    def _log(self, msg):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", msg + "\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def choose_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.path = p
            self.file_label.configure(text=os.path.basename(p))

    def start(self):
        if not self.path:
            messagebox.showwarning("File", "Choose a file first."); return
        if not self.password.get():
            messagebox.showwarning("Password", "Enter a password."); return
        threading.Thread(target=self.send, daemon=True).start()

    def send(self):
        try:
            dst = self.ip.get().strip()
            port = int(self.port.get())
            password = self.password.get()
            with open(self.path, "rb") as f:
                data = f.read()

            digest = hashlib.sha256(data).digest()
            name = os.path.basename(self.path)
            chunks = [data[i:i+CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)] or [b""]
            total = len(chunks)
            sid = struct.unpack("!Q", os.urandom(8))[0]

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.log(f"Session: {sid}")
            self.log(f"File: {name} | Size: {len(data)} bytes | Chunks: {total}")

            for seq, plain in enumerate(chunks):
                template = Packet(0, sid, seq, total, len(data), name, plain,
                                  digest, b"", b"", b"")
                aad = aad_for(template)
                salt, nonce, tag, cipher = encrypt_chunk(password, plain, aad)
                packet = Packet(0, sid, seq, total, len(data), name, cipher,
                                digest, salt, nonce, tag)
                raw = build_packet(packet)
                sock.sendto(raw, (dst, port))
                pct = (seq + 1) / total
                self.after(0, lambda v=pct: self.progress.set(v))
                self.after(0, lambda s=seq+1, t=total:
                           self.stats.configure(text=f"Sent {s}/{t} packets"))
                self.log(f"Packet {seq+1}/{total} | {len(raw)} bytes")

            sock.close()
            self.log("✓ Transfer completed.")
        except Exception as e:
            self.log("✗ ERROR: " + str(e))

if __name__ == "__main__":
    app = SenderV2(); app.mainloop()
