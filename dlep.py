#!/usr/bin/env python3
"""DLEP Studio — générateur hors ligne RFC 8175 (§11–13).
Python 3.9+ et Tkinter. Lancer avec python dlep_generator.py.
Auto-tests : python dlep_generator.py --self-test
Référence : https://www.rfc-editor.org/rfc/rfc8175.html
"""
import ipaddress
import re
import struct
import sys
from collections import Counter
from pathlib import Path

SIGNALS = {1: "Peer Discovery", 2: "Peer Offer"}
MESSAGES = dict(
    enumerate(
        [
            "Session Initialization",
            "Session Initialization Response",
            "Session Update",
            "Session Update Response",
            "Session Termination",
            "Session Termination Response",
            "Destination Up",
            "Destination Up Response",
            "Destination Announce",
            "Destination Announce Response",
            "Destination Down",
            "Destination Down Response",
            "Destination Update",
            "Link Characteristics Request",
            "Link Characteristics Response",
            "Heartbeat"
        ], 1
    )
)
ITEMS = dict(
    enumerate(
        [
            "Status",
            "IPv4 Connection Point",
            "IPv6 Connection Point",
            "Peer Type",
            "Heartbeat Interval",
            "Extensions Supported",
            "MAC Address",
            "IPv4 Address",
            "IPv6 Address",
            "IPv4 Attached Subnet",
            "IPv6 Attached Subnet",
            "MDRR",
            "MDRT",
            "CDRR",
            "CDRT",
            "Latency",
            "Resources",
            "RLQR",
            "RLQT",
            "MTU"
        ], 1
    )
)
# Chaque tuple définit un champ (libellé, valeur d'exemple).
FIELDS = {
    1: [("Code de statut (0 = Success)", "0"), ("Texte UTF-8 (facultatif)", "")],
    2: [
        ("TLS (0 ou 1)", "0"),
        ("Adresse IPv4", "192.0.2.1"),
        ("Port TCP (facultatif)", "854")
    ],
    3: [
        ("TLS (0 ou 1)", "0"),
        ("Adresse IPv6", "2001:db8::1"),
        ("Port TCP (facultatif)", "854")
    ],
    4: [("Secured Medium (0 ou 1)", "0"), ("Description UTF-8", "DLEP test")],
    5: [("Intervalle (ms)", "1000")],
    6: [("IDs d'extension (séparés par virgules)", "1")],
    7: [("MAC (6 ou 8 octets)", "02:00:00:00:00:01")],
    8: [("Add/Drop (1 = ajout, 0 = retrait)", "1"), ("Adresse IPv4", "192.0.2.10")],
    9: [("Add/Drop (1 = ajout, 0 = retrait)", "1"), ("Adresse IPv6", "2001:db8::10")],
    10: [
        ("Add/Drop (1 = ajout, 0 = retrait)", "1"),
        ("Sous-réseau IPv4 / CIDR", "192.0.2.0/24")
    ],
    11: [
        ("Add/Drop (1 = ajout, 0 = retrait)", "1"),
        ("Sous-réseau IPv6 / CIDR", "2001:db8::/64")
    ],
    12: [("Débit maximal RX (bit/s)", "10000000")],
    13: [("Débit maximal TX (bit/s)", "10000000")],
    14: [("Débit courant RX (bit/s)", "5000000")],
    15: [("Débit courant TX (bit/s)", "5000000")],
    16: [("Latence (µs)", "10000")],
    17: [("Ressources (0–100 %)", "80")],
    18: [("Qualité RX (0–100)", "90")],
    19: [("Qualité TX (0–100)", "90")],
    20: [("MTU (octets)", "1500")],
}
# Modèles minimaux (les métriques optionnelles dépendent de la session).
REQUIRED = {
    1: [4, 5], 2: [1, 4, 5, 12, 13, 14, 15, 16], 3: [], 4: [1], 5: [1],
    6: [], 7: [7], 8: [7, 1], 9: [7], 10: [7, 1], 11: [7], 12: [7, 1],
    13: [7], 14: [7], 15: [7, 1], 16: []
}
IPS = {8, 9, 10, 11}
METRICS = set(range(12, 21))
OPTIONAL = {
    1: {6} | IPS, 2: {6} | IPS | METRICS, 3: IPS | METRICS, 7: IPS | METRICS,
    9: {8, 9}, 10: IPS | METRICS, 13: IPS | METRICS, 14: {14, 15, 16},
    15: METRICS
}


def integer(s, limit, minimum=0):
    s = str(s).strip()
    try:
        n = int(s, 16 if s.lower().startswith("0x") else 10)
    except ValueError:
        raise ValueError(f"Entier invalide : {s!r}") from None
    if not minimum <= n <= limit:
        raise ValueError(f"Valeur {n} hors limites ({minimum} à {limit}).")
    return n


def raw_hex(s):
    s = re.sub(r"[\s:\-]", "", s)
    return bytes.fromhex(s)


def encode_value(t, values):
    v = values
    if t == 1:
        return bytes([integer(v[0], 255)]) + v[1].encode("utf-8")
    if t == 4:
        return bytes([integer(v[0], 1)]) + v[1].encode("utf-8")
    if t in (2, 3, 8, 9):
        ip = (ipaddress.IPv4Address if t in (2, 8) else ipaddress.IPv6Address)(
            v[1].strip()
        )
        data = bytes([integer(v[0], 1)]) + ip.packed
        if t in (2, 3) and v[2].strip():
            data += struct.pack("!H", integer(v[2], 65535, 1))
        return data
    if t == 5:
        return struct.pack("!I", integer(v[0], 2 ** 32 - 1, 1))
    if t == 6:
        ids = [integer(s, 65534, 1) for s in v[0].split(",") if s.strip()]
        if not ids or len(ids) != len(set(ids)):
            raise ValueError("Saisir une liste non vide d'identifiants distincts.")
        return b"".join(struct.pack("!H", n) for n in ids)
    if t == 7:
        data = raw_hex(v[0])
        if len(data) not in (6, 8):
            raise ValueError("Adresse MAC : 6 ou 8 octets requis.")
        return data
    if t in (10, 11):
        net = (ipaddress.IPv4Network if t == 10 else ipaddress.IPv6Network)(
            v[1].strip()
        )
        return bytes([integer(v[0], 1)]) + net.network_address.packed + bytes([
            net.prefixlen
        ])
    if 12 <= t <= 16:
        return struct.pack("!Q", integer(v[0], 2 ** 64 - 1))
    if 17 <= t <= 19:
        return bytes([integer(v[0], 100)])
    if t == 20:
        return struct.pack("!H", integer(v[0], 65535))
    raise ValueError("Type non pris en charge en mode guidé.")


def decode_value(t, v):
    if t in (1, 4):
        result = [str(v[0]), v[1:].decode("utf-8")]
    elif t in (2, 3, 8, 9):
        n = 4 if t in (2, 8) else 16
        result = [str(v[0]), str(ipaddress.ip_address(v[1:1 + n]))]
        if t in (2, 3):
            result.append(
                str(int.from_bytes(v[1 + n:], "big")) if len(v) > 1 + n else ""
            )
    elif t == 6:
        result = [
            ",".join(
                str(int.from_bytes(v[n:n + 2], "big")) for n in range(0, len(v), 2)
            )
        ]
    elif t == 7:
        result = [v.hex(":").upper()]
    elif t in (10, 11):
        result = [str(v[0]), f"{ipaddress.ip_address(v[1:-1])}/{v[-1]}"]
    elif t in FIELDS:
        result = [str(int.from_bytes(v, "big"))]
    else:
        raise ValueError("Type personnalisé")
    if encode_value(t, result) != v:
        raise ValueError("Valeur non standard")
    return result


def tlv(t, value):
    if not 0 <= t <= 65535 or len(value) > 65535:
        raise ValueError("Type ou longueur de Data Item hors limites (16 bits).")
    return struct.pack("!HH", t, len(value)) + value


def frame(signal, t, items):
    payload = b"".join(tlv(i, v) for i, v in items)
    if len(payload) > 65535:
        raise ValueError("La charge utile DLEP dépasse 65 535 octets.")
    if not 0 <= t <= 65535:
        raise ValueError("Type de trame hors limites.")
    return (b"DLEP" if signal else b"") + struct.pack("!HH", t, len(payload)) + payload


def defaults(t):
    return [v for _, v in FIELDS[t]]


def template(signal, t):
    types = ([4] if t == 1 else [4, 2]) if signal else REQUIRED.get(t, [])
    if not signal and t == 7:
        types = types + [8]
    if not signal and t == 9:
        types = types + [8]
    if not signal and t == 5:
        return [(1, bytes([255]))]
    if not signal and t == 14:
        types = types + [14]
    if not signal and t == 15:
        types = types + [12, 13, 14, 15, 16]
    return [(i, encode_value(i, defaults(i))) for i in types]


def diagnostics(signal, t, items):
    """Contrôles structurels simples; pas de machine d'état DLEP."""
    if t not in (SIGNALS if signal else MESSAGES):
        return ["Type de trame personnalisé : règles de contenu non vérifiées."]
    need = [] if signal else REQUIRED[t]
    allowed = ({4} if t == 1 else {2, 3, 4}) if signal else set(need) | OPTIONAL.get(
        t,
        set()
    )
    c = Counter(i for i, _ in items)
    issues = [f"Data Item obligatoire absent : {ITEMS[i]}." for i in need if not c[i]]
    if not signal and t == 14 and not any(c[k] for k in (14, 15, 16)):
        issues.append("Link Characteristics Request : CDRR, CDRT ou Latency requis.")
    for i, n in c.items():
        name = ITEMS.get(i, f"Type {i}")
        if i not in allowed:
            issues.append(f"{name} non prévu par le modèle de base pour cette trame.")
        if n > 1 and i not in (2, 3, 8, 9, 10, 11):
            issues.append(f"{name} présent plusieurs fois.")
    if len(set(items)) < len(items):
        issues.append("Data Items identiques en double.")
    for i, v in items:
        lengths = {
            2: (5, 7),
            3: (17, 19),
            5: (4,),
            7: (6, 8),
            8: (5,),
            9: (17,),
            10: (6,),
            11: (18,),
            **{k: (8,) for k in range(12, 17)},
            17: (1,),
            18: (1,),
            19: (1,),
            20: (2,)
        }
        if i in lengths and len(v) not in lengths[i]:
            issues.append(f"{ITEMS[i]} : longueur invalide.")
        if i in (1, 4):
            if not v:
                issues.append(f"{ITEMS[i]} : valeur vide.")
            else:
                try:
                    v[1:].decode("utf-8")
                except UnicodeDecodeError:
                    issues.append(f"{ITEMS[i]} : texte UTF-8 invalide.")
        if i in (2, 3, 4, 8, 9, 10, 11) and v and v[0] > 1:
            issues.append(f"{ITEMS[i]} : bits réservés non nuls.")
        if i == 5 and len(v) == 4 and not int.from_bytes(v, "big"):
            issues.append("Heartbeat Interval nul.")
        if i == 6 and (len(v) % 2 or not v):
            issues.append("Extensions Supported : longueur impaire ou vide.")
        if i in (17, 18, 19) and len(v) == 1 and v[0] > 100:
            issues.append(f"{ITEMS[i]} : valeur supérieure à 100.")
        if i in (10, 11) and len(v) == (6 if i == 10 else 18) and v[-1] > (
        32 if i == 10 else 128):
            issues.append(f"{ITEMS[i]} : préfixe hors limites.")
        if not signal and t in (1, 2) and i in IPS and v and v[0] != 1:
            issues.append(f"{ITEMS[i]} : ajout requis à l'initialisation.")
    values = dict(items)
    for maximum, current in [(12, 14), (13, 15)]:
        if maximum in values and current in values and len(values[maximum]) == len(
                values[current]
        ) == 8:
            if values[current] > values[maximum]:
                issues.append(f"{ITEMS[current]} dépasse {ITEMS[maximum]}.")
    return issues


def dump(data):
    return "\n".join(
        f"{n:04X}  {data[n:n + 16].hex(' ').upper():47}  "
        + "".join(chr(b) if 32 <= b < 127 else "." for b in data[n:n + 16])
            for n in range(0, len(data), 16)
    )


def self_test():
    assert frame(False, 16, []) == bytes.fromhex("00100000")
    assert frame(True, 1, []) == bytes.fromhex("444c455000010000")
    assert tlv(5, encode_value(5, ["1000"])) == bytes.fromhex("00050004000003e8")
    assert encode_value(10, ["1", "192.0.2.0/24"]) == bytes.fromhex("01c000020018")
    assert encode_value(2, ["0", "192.0.2.1", "854"]) == bytes.fromhex("00c00002010356")
    assert encode_value(4, ["1", "é"]) == bytes.fromhex("01c3a9")
    assert encode_value(12, ["10000000"]) == bytes.fromhex("0000000000989680")
    for t in ITEMS:
        v = encode_value(t, defaults(t))
        assert encode_value(t, decode_value(t, v)) == v
        assert struct.unpack("!HH", tlv(t, v)[:4]) == (t, len(v))
    for sig, types in ((True, SIGNALS), (False, MESSAGES)):
        for t in types:
            items = template(sig, t);
            data = frame(sig, t, items);
            offset = 4 if sig else 0
            assert struct.unpack("!HH", data[offset:offset + 4]) == (
                t,
                len(data) - offset - 4
            )
            assert not diagnostics(sig, t, items), (t, diagnostics(sig, t, items))
    for t, v in ((5, ["0"]), (17, ["101"]), (7, ["00"]), (8, ["2", "192.0.2.1"])):
        try:
            encode_value(t, v)
        except ValueError:
            pass
        else:
            raise AssertionError(t)
    assert diagnostics(False, 1, [])
    assert diagnostics(False, 16, [(1, b"\x00")])
    print("OK : vecteurs binaires, 20 Data Items, 18 modèles, contrôles d'erreurs.")


def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    class Studio:
        def __init__(self, root):
            self.root = root
            root.title("DLEP Studio | Générateur de trames")
            root.geometry("1140x760");
            root.minsize(890, 650)
            root.configure(bg="#101c2c")
            style = ttk.Style(root);
            style.theme_use("clam")
            style.configure(
                ".",
                font=("Arial", 10),
                background="#edf2f7",
                foreground="#172b40"
            )
            style.configure("TFrame", background="#edf2f7")
            style.configure("TLabel", background="#edf2f7", foreground="#172b40")
            style.configure("TLabelframe", background="#edf2f7")
            style.configure(
                "TLabelframe.Label",
                background="#edf2f7",
                foreground="#172b40",
                font=("Arial", 10, "bold")
            )
            style.configure("TButton", padding=(10, 6))
            style.configure(
                "Accent.TButton",
                background="#146e83",
                foreground="white",
                font=("Arial", 10, "bold")
            )
            style.map("Accent.TButton", background=[("active", "#0d5264")])
            style.configure(
                "Treeview",
                rowheight=27,
                background="white",
                fieldbackground="white"
            )
            style.configure(
                "Treeview.Heading",
                font=("Arial", 10, "bold"),
                background="#dce6ee"
            )
            style.map(
                "Treeview",
                background=[("selected", "#146e83")],
                foreground=[("selected", "white")]
            )
            header = tk.Frame(root, bg="#101c2c", padx=22, pady=14);
            header.pack(fill="x")
            tk.Label(
                header,
                text="DLEP STUDIO",
                font=("Arial", 21, "bold"),
                bg="#101c2c",
                fg="white"
            ).pack(side="left")
            tk.Label(
                header,
                text="RFC 8175  /  Génération hors ligne",
                font=("Arial", 10),
                bg="#101c2c",
                fg="#a9c5d5"
            ).pack(side="right")
            body = ttk.Frame(root, padding=(18, 12));
            body.pack(fill="both", expand=True)
            body.columnconfigure(0, weight=1);
            body.rowconfigure(2, weight=3);
            body.rowconfigure(4, weight=2)
            top = ttk.LabelFrame(body, text="Trame DLEP", padding=10);
            top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
            top.columnconfigure(3, weight=1)
            self.kind = tk.StringVar(value="Message TCP")
            self.kindbox = ttk.Combobox(
                top,
                textvariable=self.kind,
                values=["Message TCP", "Signal UDP"],
                state="readonly",
                width=15
            )
            ttk.Label(top, text="Famille").grid(
                row=0,
                column=0,
                sticky="w",
                padx=(0, 8)
            )
            self.kindbox.grid(row=0, column=1, sticky="w", padx=(0, 18))
            self.kindbox.bind("<<ComboboxSelected>>", self.change_kind)
            ttk.Label(top, text="Type").grid(row=0, column=2, padx=(0, 8))
            self.typ = tk.StringVar();
            self.typebox = ttk.Combobox(
                top,
                textvariable=self.typ,
                state="readonly",
                width=42
            )
            self.typebox.grid(row=0, column=3, sticky="ew", padx=(0, 10));
            self.typebox.bind("<<ComboboxSelected>>", self.change_type)
            self.custom = tk.StringVar(value="65520")
            self.custom_entry = ttk.Entry(top, textvariable=self.custom, width=8);
            self.custom_entry.grid(row=0, column=4, padx=(0, 10))
            self.custom_entry.bind("<KeyRelease>", lambda e: self.refresh())
            ttk.Button(top, text="Charger le modèle", command=self.load_template).grid(
                row=0,
                column=5
            )
            self.summary = tk.StringVar()
            ttk.Label(top, textvariable=self.summary).grid(
                row=1,
                column=0,
                columnspan=6,
                sticky="w",
                pady=(8, 0)
            )
            ttk.Label(
                body,
                text="Data Items  •  Type / Length / Value",
                font=("Arial", 12, "bold")
            ).grid(row=1, column=0, sticky="w", pady=(2, 6))
            mid = ttk.Frame(body);
            mid.grid(row=2, column=0, sticky="nsew");
            mid.columnconfigure(0, weight=3);
            mid.columnconfigure(1, weight=2);
            mid.rowconfigure(0, weight=1)
            left = ttk.Frame(mid);
            left.grid(row=0, column=0, sticky="nsew", padx=(0, 12));
            left.columnconfigure(0, weight=1);
            left.rowconfigure(0, weight=1)
            self.tree = ttk.Treeview(
                left,
                columns=("type", "name", "length", "value"),
                show="headings",
                selectmode="browse"
            )
            for key, head, width in [
                ("type", "Type", 52),
                ("name", "Data Item", 176),
                ("length", "Octets", 62),
                ("value", "Value (hex)", 220)
            ]:
                self.tree.heading(key, text=head);
                self.tree.column(
                    key,
                    width=width,
                    minwidth=40,
                    stretch=key in ("name", "value")
                )
            self.tree.grid(row=0, column=0, sticky="nsew")
            sb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview);
            sb.grid(row=0, column=1, sticky="ns");
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.bind("<<TreeviewSelect>>", self.select_item)
            buttons = ttk.Frame(left);
            buttons.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(7, 0))
            for label, cmd in [
                ("Supprimer", self.remove),
                ("↑", lambda: self.move(-1)),
                ("↓", lambda: self.move(1)),
                ("Tout vider", self.clear)
            ]:
                ttk.Button(buttons, text=label, command=cmd).pack(
                    side="left",
                    padx=(0, 5)
                )
            editor = ttk.LabelFrame(mid, text="Éditeur de Data Item", padding=10);
            editor.grid(row=0, column=1, sticky="nsew");
            editor.columnconfigure(0, weight=1)
            self.itemtype = tk.StringVar(value="5 — Heartbeat Interval")
            self.itembox = ttk.Combobox(
                editor,
                textvariable=self.itemtype,
                values=[f"{k} — {v}" for k, v in ITEMS.items()] + ["Personnalisé"],
                state="readonly"
            )
            self.itembox.grid(row=0, column=0, sticky="ew");
            self.itembox.bind("<<ComboboxSelected>>", lambda e: self.make_fields())
            self.raw = tk.BooleanVar(value=False)
            ttk.Checkbutton(
                editor,
                text="Saisie hexadécimale brute",
                variable=self.raw,
                command=self.make_fields
            ).grid(row=1, column=0, sticky="w", pady=6)
            self.form = ttk.Frame(editor);
            self.form.grid(row=2, column=0, sticky="ew");
            self.form.columnconfigure(0, weight=1)
            row = ttk.Frame(editor);
            row.grid(row=3, column=0, sticky="ew", pady=(10, 0))
            ttk.Button(
                row,
                text="Ajouter",
                style="Accent.TButton",
                command=lambda: self.apply_item(False)
            ).pack(side="left", padx=(0, 5))
            ttk.Button(
                row,
                text="Remplacer sélection",
                command=lambda: self.apply_item(True)
            ).pack(side="left")
            self.hint = tk.StringVar(
                value="Sélectionner une ligne pour modifier sa valeur."
            )
            ttk.Label(editor, textvariable=self.hint, wraplength=310).grid(
                row=4,
                column=0,
                sticky="w",
                pady=(8, 0)
            )
            outhead = ttk.Frame(body);
            outhead.grid(row=3, column=0, sticky="ew", pady=(12, 5))
            ttk.Label(
                outhead,
                text="Aperçu de la trame",
                font=("Arial", 12, "bold")
            ).pack(side="left")
            self.size = tk.StringVar();
            ttk.Label(outhead, textvariable=self.size).pack(side="right")
            out = ttk.Frame(body);
            out.grid(row=4, column=0, sticky="nsew");
            out.columnconfigure(0, weight=1);
            out.rowconfigure(0, weight=1)
            self.preview = tk.Text(
                out,
                height=7,
                font=("TkFixedFont", 11),
                bg="#172b40",
                fg="#d7eff3",
                relief="flat",
                padx=12,
                pady=10,
                wrap="none",
                state="disabled"
            )
            self.preview.grid(row=0, column=0, sticky="nsew");
            scroll = ttk.Scrollbar(out, command=self.preview.yview);
            scroll.grid(row=0, column=1, sticky="ns");
            self.preview.configure(yscrollcommand=scroll.set)
            self.validation = tk.StringVar()
            self.validation_label = tk.Label(
                body,
                textvariable=self.validation,
                bg="#edf2f7",
                fg="#12645a",
                anchor="w",
                justify="left",
                wraplength=950,
                font=("Arial", 10)
            )
            self.validation_label.grid(row=5, column=0, sticky="ew", pady=(6, 4))
            footer = ttk.Frame(body);
            footer.grid(row=6, column=0, sticky="ew")
            ttk.Button(footer, text="Vérifier", command=self.check).pack(
                side="left",
                padx=(0, 5)
            )
            ttk.Button(footer, text="Copier HEX", command=self.copy).pack(
                side="right",
                padx=(5, 0)
            )
            ttk.Button(
                footer,
                text="Exporter .txt",
                command=lambda: self.export(False)
            ).pack(side="right", padx=(5, 0))
            ttk.Button(
                footer,
                text="Exporter .bin",
                style="Accent.TButton",
                command=lambda: self.export(True)
            ).pack(side="right", padx=(5, 0))
            self.items = [];
            self.data = None;
            self.issues = []
            self.make_fields();
            self.change_kind(initial=True)

        def signal(self):
            return self.kind.get() == "Signal UDP"

        def code(self):
            return integer(
                self.custom.get(),
                65535
            ) if self.typ.get() == "Personnalisé" else int(self.typ.get().split(" ")[0])

        def change_kind(self, event=None, initial=False):
            types = SIGNALS if self.signal() else MESSAGES
            self.typebox.configure(
                values=[f"{k} — {v}" for k, v in types.items()] + ["Personnalisé"]
            )
            self.typebox.current(0);
            self.change_type()
            if initial:
                self.load_template()

        def change_type(self, event=None):
            self.custom_entry.configure(
                state="normal" if self.typ.get() == "Personnalisé" else "disabled"
            )
            self.refresh()

        def load_template(self):
            try:
                t = self.code()
            except ValueError as e:
                messagebox.showerror("Type invalide", str(e)); return
            if self.items and self.items != template(
                self.signal(),
                t
            ) and not messagebox.askyesno(
                "Charger le modèle",
                "Remplacer les Data Items actuels ?"
            ):
                return
            self.items = template(self.signal(), t);
            self.refresh()

        def make_fields(self, existing=None):
            for widget in self.form.winfo_children():
                widget.destroy()
            self.vars = []
            custom = self.itemtype.get() == "Personnalisé"
            if custom or self.raw.get():
                specs = [
                    ("Type numérique", "65408"),
                    ("Valeur hexadécimale", "")
                ] if custom else [("Valeur hexadécimale", "")]
            else:
                specs = FIELDS[int(self.itemtype.get().split(" ")[0])]
            for n, (label, value) in enumerate(specs):
                ttk.Label(self.form, text=label).grid(
                    row=2 * n,
                    column=0,
                    sticky="w",
                    pady=(3, 1)
                )
                var = tk.StringVar(
                    value=existing[n] if existing is not None else value
                );
                self.vars.append(var)
                ttk.Entry(self.form, textvariable=var).grid(
                    row=2 * n + 1,
                    column=0,
                    sticky="ew"
                )
            self.hint.set(
                "HEX : octets séparés par espaces, ou chaîne continue." if custom or self.raw.get() else "Les longueurs TLV sont calculées automatiquement."
            )

        def selected(self):
            sel = self.tree.selection()
            return int(sel[0]) if sel else None

        def select_item(self, event=None):
            n = self.selected()
            if n is None or n >= len(self.items):
                return
            t, v = self.items[n]
            self.itemtype.set(f"{t} — {ITEMS[t]}" if t in ITEMS else "Personnalisé")
            try:
                fields = decode_value(t, v);
                self.raw.set(False)
            except (ValueError, IndexError):
                self.raw.set(True)
                fields = ([str(t)] if t not in ITEMS else []) + [v.hex(" ").upper()]
            self.make_fields(fields)

        def apply_item(self, replace):
            n = self.selected()
            if replace and n is None:
                messagebox.showinfo(
                    "Sélection",
                    "Sélectionner un Data Item à remplacer."
                ); return
            try:
                vals = [v.get() for v in self.vars]
                if self.itemtype.get() == "Personnalisé":
                    t = integer(vals[0], 65535); v = raw_hex(vals[1])
                else:
                    t = int(self.itemtype.get().split(" ")[0]);
                    v = raw_hex(vals[0]) if self.raw.get() else encode_value(t, vals)
                tlv(t, v)
                candidate = self.items.copy()
                if replace:
                    candidate[n] = (t, v)
                else:
                    candidate.append((t, v))
                frame(self.signal(), self.code(), candidate)
                self.items = candidate;
                self.refresh(select=n if replace else len(candidate) - 1)
            except ValueError as e:
                messagebox.showerror("Valeur invalide", str(e))

        def remove(self):
            n = self.selected()
            if n is not None:
                self.items.pop(n); self.refresh()

        def move(self, delta):
            n = self.selected()
            if n is not None and 0 <= n + delta < len(self.items):
                self.items[n], self.items[n + delta] = self.items[
                    n + delta
                ], self.items[n];
                self.refresh(select=n + delta)

        def clear(self):
            self.items = [];
            self.refresh()

        def refresh(self, select=None):
            self.tree.delete(*self.tree.get_children())
            for n, (t, v) in enumerate(self.items):
                display = v[:48].hex(" ").upper() + (" …" if len(v) > 48 else "")
                self.tree.insert(
                    "",
                    "end",
                    iid=str(n),
                    values=(t, ITEMS.get(t, "Personnalisé"), len(v), display)
                )
            if select is not None:
                self.tree.selection_set(str(select)); self.tree.see(str(select))
            try:
                t = self.code();
                self.data = frame(self.signal(), t, self.items)
                self.issues = diagnostics(self.signal(), t, self.items)
                h = 8 if self.signal() else 4
                self.summary.set(
                    f"Type : {t} (0x{t:04X})    |    En-tête : {h} octets    |    Length : {len(self.data) - h} octets"
                )
                self.size.set(f"{len(self.items)} TLV  •  {len(self.data)} octets")
                output = dump(self.data)
                self.validation.set(
                    f"⚠ {len(self.issues)} avertissement(s) — cliquer sur Vérifier." if self.issues else "Contrôles de base OK — longueurs et structure."
                )
                self.validation_label.configure(
                    fg="#985414" if self.issues else "#12645a"
                )
            except ValueError as e:
                self.data = None;
                self.issues = [str(e)];
                output = "";
                self.summary.set("Trame invalide");
                self.size.set("—")
                self.validation.set(str(e));
                self.validation_label.configure(fg="#b42318")
            self.preview.configure(state="normal");
            self.preview.delete("1.0", "end");
            self.preview.insert("1.0", output);
            self.preview.configure(state="disabled")

        def check(self):
            if self.issues:
                messagebox.showwarning(
                    "Contrôles de base",
                    "\n".join(
                        self.issues
                    ) + "\n\nLa cohérence de session n'est pas vérifiée."
                )
            else:
                messagebox.showinfo(
                    "Contrôles de base",
                    "Aucune anomalie structurelle détectée.\nLa cohérence de session n'est pas vérifiée."
                )

        def copy(self):
            if self.data is not None:
                self.root.clipboard_clear();
                self.root.clipboard_append(self.data.hex(" ").upper())
                self.root.update_idletasks()

        def export(self, binary):
            if self.data is None:
                messagebox.showerror("Export", "Trame invalide."); return
            if self.issues and not messagebox.askyesno(
                "Export avec avertissements",
                "Des avertissements sont présents. Exporter quand même ?"
            ):
                return
            ext = ".bin" if binary else ".txt"
            path = filedialog.asksaveasfilename(
                defaultextension=ext,
                filetypes=[("Trame binaire" if binary else "Hexadécimal", f"*{ext}")],
                initialfile="dlep" + ext
            )
            if path:
                try:
                    if binary:
                        Path(path).write_bytes(self.data)
                    else:
                        Path(path).write_text(
                            self.data.hex(" ").upper() + "\n",
                            encoding="ascii"
                        )
                    messagebox.showinfo("Export", "Trame enregistrée.")
                except OSError as e:
                    messagebox.showerror("Export", str(e))

    root = tk.Tk();
    Studio(root);
    root.mainloop()


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        main()
