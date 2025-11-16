import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
import os
import base64
import hashlib
from typing import List, Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.backends import default_backend

backend = default_backend()

# ---------- Padding helpers ----------
def pad_data(data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()

def unpad_data(data: bytes) -> bytes:
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()

# ---------- Real Camellia encrypt/decrypt (CBC) ----------
def camellia_encrypt_real(key: bytes, plaintext: bytes) -> str:
    iv = os.urandom(16)
    cipher = Cipher(algorithms.Camellia(key), modes.CBC(iv), backend=backend)
    encryptor = cipher.encryptor()
    padded = pad_data(plaintext)
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(iv + ciphertext).decode()  # IV + ciphertext

def camellia_decrypt_real(key: bytes, encrypted_b64: str) -> bytes:
    raw = base64.b64decode(encrypted_b64)
    iv = raw[:16]
    ciphertext = raw[16:]
    cipher = Cipher(algorithms.Camellia(key), modes.CBC(iv), backend=backend)
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    return unpad_data(padded)

# ---------- Pedagogical Feistel-style visualization ----------
# (Educational simulation for first 128-bit block only)
def bytes_to_hex(b: bytes) -> str:
    return b.hex().upper()

def split_block_128(block: bytes) -> Tuple[bytes, bytes]:
    assert len(block) == 16
    return block[:8], block[8:]

def join_block_128(l: bytes, r: bytes) -> bytes:
    return l + r

def derive_sim_round_keys(key: bytes, rounds: int = 18) -> List[bytes]:
    rks = []
    for i in range(1, rounds + 1):
        h = hashlib.sha256(key + i.to_bytes(2, 'big')).digest()
        rks.append(h[:8])
    return rks

def feistel_F_function_sim(R: bytes, round_key: bytes) -> bytes:
    return hashlib.sha256(R + round_key).digest()[:8]

def feistel_encrypt_visual(key: bytes, block128: bytes, rounds: int = 18) -> Tuple[bytes, List[str]]:
    L, R = split_block_128(block128)
    trace: List[str] = []
    trace.append(f"Start: L={bytes_to_hex(L)}  R={bytes_to_hex(R)}")
    rks = derive_sim_round_keys(key, rounds)
    for idx, rk in enumerate(rks, start=1):
        F = feistel_F_function_sim(R, rk)
        newL = bytes(a ^ b for a, b in zip(L, F))
        trace.append(f"Round {idx:02d}: RK={bytes_to_hex(rk)} F={bytes_to_hex(F)} -> L'={bytes_to_hex(newL)} (before swap)")
        # swap
        L, R = R, newL
        trace.append(f"         After swap: L={bytes_to_hex(L)}  R={bytes_to_hex(R)}")
    final = join_block_128(L, R)
    trace.append(f"Final Block: {bytes_to_hex(final)}")
    return final, trace

def feistel_decrypt_visual(key: bytes, block128: bytes, rounds: int = 18) -> Tuple[bytes, List[str]]:
    L, R = split_block_128(block128)
    trace: List[str] = []
    trace.append(f"Start (cipher block): L={bytes_to_hex(L)}  R={bytes_to_hex(R)}")
    rks = derive_sim_round_keys(key, rounds)
    # reverse rounds
    for idx, rk in enumerate(reversed(rks), start=1):
        # inverse of swap
        R, L = L, R
        F = feistel_F_function_sim(R, rk)
        origL = bytes(a ^ b for a, b in zip(L, F))
        round_no = rounds - idx + 1
        trace.append(f"InvRound {round_no:02d}: RK={bytes_to_hex(rk)} F={bytes_to_hex(F)} -> origL={bytes_to_hex(origL)}")
        L = origL
        trace.append(f"         State: L={bytes_to_hex(L)}  R={bytes_to_hex(R)}")
    final = join_block_128(L, R)
    trace.append(f"Recovered Block: {bytes_to_hex(final)}")
    return final, trace

# ---------- KDF ----------
def derive_key_pbkdf2(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=16, salt=salt, iterations=200000, backend=backend)
    return kdf.derive(password.encode())

# ---------- Tkinter UI ----------
class CamelliaApp:
    def __init__(self, root):
        self.root = root
        root.title("Camellia-128 — Choose Operation")
        root.geometry("380x140")
        self.build_home()

    def build_home(self):
        for w in self.root.winfo_children():
            w.destroy()

        lbl = tk.Label(self.root, text="Select an operation", font=("Segoe UI", 12))
        lbl.pack(pady=8)

        btn_enc = tk.Button(self.root, text="Encrypt", width=20, command=self.open_encrypt_window)
        btn_enc.pack(pady=6)

        btn_dec = tk.Button(self.root, text="Decrypt", width=20, command=self.open_decrypt_window)
        btn_dec.pack(pady=6)

    def open_encrypt_window(self):
        win = tk.Toplevel(self.root)
        win.title("Encrypt — Camellia-128")
        win.geometry("900x700")
        EncryptWindow(win)

    def open_decrypt_window(self):
        win = tk.Toplevel(self.root)
        win.title("Decrypt — Camellia-128")
        win.geometry("900x700")
        DecryptWindow(win)

class EncryptWindow:
    def __init__(self, root):
        self.root = root
        # Key method
        frame = tk.Frame(root)
        frame.pack(anchor='w', padx=10, pady=6)
        tk.Label(frame, text="Key method:").pack(side='left')
        self.key_method = tk.StringVar(value='random')
        tk.Radiobutton(frame, text='Random', variable=self.key_method, value='random').pack(side='left', padx=6)
        tk.Radiobutton(frame, text='Password → KDF', variable=self.key_method, value='kdf').pack(side='left', padx=6)

        # Password entry (for KDF)
        pframe = tk.Frame(root)
        pframe.pack(fill='x', padx=10, pady=4)
        tk.Label(pframe, text="Password (for KDF only):").pack(anchor='w')
        self.password_entry = tk.Entry(pframe, show='*', width=80)
        self.password_entry.pack(fill='x')

        # Message box
        mframe = tk.Frame(root)
        mframe.pack(fill='both', expand=False, padx=10, pady=6)
        tk.Label(mframe, text="Message to encrypt:").pack(anchor='w')
        self.msg_box = scrolledtext.ScrolledText(mframe, height=6)
        self.msg_box.pack(fill='both')

        # Visualizer / output
        viz_frame = tk.Frame(root)
        viz_frame.pack(fill='both', expand=True, padx=10, pady=6)
        tk.Label(viz_frame, text='Visualizer / Output:').pack(anchor='w')
        self.viz_box = scrolledtext.ScrolledText(viz_frame, height=20)
        self.viz_box.pack(fill='both', expand=True)

        # Buttons
        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=6)
        tk.Button(btn_frame, text="Encrypt", command=self.encrypt_action).pack(side='left', padx=6)
        tk.Button(btn_frame, text="Close", command=root.destroy).pack(side='left', padx=6)

    def encrypt_action(self):
        self.viz_box.delete('1.0', tk.END)
        method = self.key_method.get()
        msg = self.msg_box.get('1.0', tk.END).rstrip('\n')
        if not msg:
            messagebox.showerror("Error", "Enter a message to encrypt.")
            return

        if method == 'random':
            key = os.urandom(16)
            salt = None
            self.viz_box.insert(tk.END, f"Generated Random Key (base64): {base64.b64encode(key).decode()}\n\n")
        else:
            password = self.password_entry.get()
            if not password:
                messagebox.showerror("Error", "Enter a password for KDF.")
                return
            salt = os.urandom(16)
            key = derive_key_pbkdf2(password, salt)
            self.viz_box.insert(tk.END, f"Salt (base64): {base64.b64encode(salt).decode()}\n")
            self.viz_box.insert(tk.END, f"Derived Key (base64): {base64.b64encode(key).decode()}\n\n")

        # Prepare first block for visualization (pad/truncate to 16 bytes)
        block = msg.encode()
        if len(block) < 16:
            block_for_vis = block.ljust(16, b"\x00")
        else:
            block_for_vis = block[:16]

        _, trace = feistel_encrypt_visual(key, block_for_vis, rounds=18)
        self.viz_box.insert(tk.END, "Per-round Feistel-style trace (first 128-bit block):\n")
        self.viz_box.insert(tk.END, '\n'.join(trace) + "\n\n")

        # Real encryption
        encrypted_b64 = camellia_encrypt_real(key, msg.encode())
        self.viz_box.insert(tk.END, "Encrypted (base64, IV+ciphertext):\n")
        self.viz_box.insert(tk.END, encrypted_b64 + "\n\n")
        

class DecryptWindow:
    def __init__(self, root):
        self.root = root
        # Decrypt method
        frame = tk.Frame(root)
        frame.pack(anchor='w', padx=10, pady=6)
        tk.Label(frame, text="Decrypt method:").pack(side='left')
        self.dec_method = tk.StringVar(value='key')
        tk.Radiobutton(frame, text='Use base64 Derived Key', variable=self.dec_method, value='key').pack(side='left', padx=6)
        #tk.Radiobutton(frame, text='Use Password + Salt (KDF)', variable=self.dec_method, value='kdf').pack(side='left', padx=6)

        # Key / password area
        key_frame = tk.Frame(root)
        key_frame.pack(fill='x', padx=10, pady=4)
        tk.Label(key_frame, text="Base64 Key (or Password for KDF mode):").pack(anchor='w')
        self.key_entry = tk.Entry(key_frame, width=80, show='*')
        self.key_entry.pack(fill='x')

        tk.Label(key_frame, text="Salt (base64) — required only for Password+Salt mode:").pack(anchor='w', pady=(6,0))
        self.salt_entry = tk.Entry(key_frame, width=80)
        self.salt_entry.pack(fill='x')

        # Ciphertext box
        cframe = tk.Frame(root)
        cframe.pack(fill='both', expand=False, padx=10, pady=6)
        tk.Label(cframe, text="Ciphertext (base64, IV+ciphertext):").pack(anchor='w')
        self.cipher_box = scrolledtext.ScrolledText(cframe, height=6)
        self.cipher_box.pack(fill='both')

        # Visualizer / output
        viz_frame = tk.Frame(root)
        viz_frame.pack(fill='both', expand=True, padx=10, pady=6)
        tk.Label(viz_frame, text='Visualizer / Output:').pack(anchor='w')
        self.viz_box = scrolledtext.ScrolledText(viz_frame, height=20)
        self.viz_box.pack(fill='both', expand=True)

        # Buttons
        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=6)
        tk.Button(btn_frame, text="Decrypt", command=self.decrypt_action).pack(side='left', padx=6)
        tk.Button(btn_frame, text="Close", command=root.destroy).pack(side='left', padx=6)

    def decrypt_action(self):
        self.viz_box.delete('1.0', tk.END)
        method = self.dec_method.get()
        key_input = self.key_entry.get().strip()
        salt_b64 = self.salt_entry.get().strip()
        cipher_text = self.cipher_box.get('1.0', tk.END).strip()
        if not cipher_text:
            messagebox.showerror("Error", "Enter ciphertext (base64 IV+ciphertext).")
            return

        if method == 'key':
            # Expect base64 derived key
            if not key_input:
                messagebox.showerror("Error", "Enter base64 key used for encryption.")
                return
            try:
                key = base64.b64decode(key_input)
            except Exception:
                messagebox.showerror("Error", "Provided key is not valid base64.")
                return
        else:
            # KDF mode: need password + salt
            password = key_input
            if not password:
                messagebox.showerror("Error", "Enter password in the top box for KDF mode.")
                return
            if not salt_b64:
                messagebox.showerror("Error", "Enter salt (base64) generated during encryption.")
                return
            try:
                salt = base64.b64decode(salt_b64)
            except Exception:
                messagebox.showerror("Error", "Salt is not valid base64.")
                return
            try:
                key = derive_key_pbkdf2(password, salt)
            except Exception as e:
                messagebox.showerror("Error", f"KDF failed: {e}")
                return

        # Attempt real decryption
        try:
            plaintext_bytes = camellia_decrypt_real(key, cipher_text)
            plaintext = plaintext_bytes.decode(errors='replace')
            self.viz_box.insert(tk.END, "Decrypted Plaintext:\n")
            self.viz_box.insert(tk.END, plaintext + "\n\n")
        except Exception as e:
            messagebox.showerror("Decryption error", f"Real decryption failed: {e}")
            return

        # Per-round inverse visualization for first ciphertext block (after IV)
        try:
            raw = base64.b64decode(cipher_text)
            if len(raw) < 16 + 16:
                # Needs IV + at least one block
                self.viz_box.insert(tk.END, "Ciphertext too short to display per-round trace.\n")
                return
            iv = raw[:16]
            ct = raw[16:]
            first_block = ct[:16]
            recovered_block, trace = feistel_decrypt_visual(key, first_block, rounds=18)
            self.viz_box.insert(tk.END, "Per-round inverse Feistel-style trace (first ciphertext block):\n")
            self.viz_box.insert(tk.END, '\n'.join(trace) + "\n\n")
            self.viz_box.insert(tk.END, "Recovered first block (hex): " + recovered_block.hex().upper() + "\n")
        except Exception as e:
            self.viz_box.insert(tk.END, f"Could not produce per-round trace: {e}\n")

# ---------- Run ----------
if __name__ == "__main__":
    root = tk.Tk()
    app = CamelliaApp(root)
    root.mainloop()
