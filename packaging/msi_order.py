#!/usr/bin/env python3
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT

"""Puts the rows of every table of the installer $1 in the order Windows needs.

Windows opens a table only if its rows are sorted by their key, where a text
counts as its number among the texts of the file. msibuild adds a row at the
end, whatever number its text gets, and nothing on Linux minds: the installer
then fails on Windows with error 2229. See [MS-CFB] for the file around the
tables.
"""

import struct
import sys

END = 0xFFFFFFFA
KEY, TEXT = 0x2000, 0x0800
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


class File:
    """A compound file, of which a stream can be read and written over."""

    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = bytearray(f.read())
        if self.data[:8] != bytes.fromhex("d0cf11e0a1b11ae1"):
            sys.exit(f"{path} is no installer")
        self.size = 1 << self.at("<H", 30)[0]
        fat = list(self.at("<109I", 76))
        following = self.at("<I", 68)[0]
        while following < END:
            *more, following = self.numbers(self.place(following), self.size)
            fat += more
        self.next = []
        for sector in fat:
            if sector < END:
                self.next += self.numbers(self.place(sector), self.size)
        places = self.chain(self.at("<I", 60)[0])
        self.next_small = [n for at in places for n in self.numbers(at, self.size)]
        self.streams = {}
        entries = [
            at + n for at in self.chain(self.at("<I", 48)[0]) for n in range(0, self.size, 128)
        ]
        self.small = self.chain(self.at("<I", entries[0] + 116)[0])
        for at in entries[1:]:
            letters = self.at("<H", at + 64)[0]
            if letters:
                name = self.at(f"<{letters // 2 - 1}H", at)
                self.streams[table(name)] = self.at("<II", at + 116)

    def at(self, kind, place):
        return struct.unpack_from(kind, self.data, place)

    def numbers(self, place, size):
        return self.at(f"<{size // 4}I", place)

    def place(self, sector):
        return (sector + 1) * self.size

    def chain(self, sector):
        places = []
        while sector < END:
            places.append(self.place(sector))
            sector = self.next[sector]
        return places

    def pieces(self, name):
        """Where the stream is in the file: places and how much is there."""
        sector, size = self.streams[name]
        if size >= 4096:
            each, places = self.size, self.chain(sector)
        else:
            each, places = 64, []
            while sector < END:
                n, rest = divmod(sector * 64, self.size)
                places.append(self.small[n] + rest)
                sector = self.next_small[sector]
        return [(at, min(each, size - n * each)) for n, at in enumerate(places)]

    def read(self, name):
        if name not in self.streams:
            return b""
        return b"".join(self.data[at : at + n] for at, n in self.pieces(name))

    def write(self, name, data):
        for at, n in self.pieces(name):
            self.data[at : at + n] = data[:n]
            data = data[n:]


def table(name):
    """What the stream of a table is called, which has two letters in one."""
    said = ""
    for c in name:
        if 0x3800 <= c < 0x4800:
            said += LETTERS[c - 0x3800 & 63] + LETTERS[c - 0x3800 >> 6]
        elif 0x4800 <= c < 0x4840:
            said += LETTERS[c - 0x4800]
        else:
            said += "!" if c == 0x4840 else chr(c)
    return said


def columns(data, widths):
    """The columns of a table, in which each is stored in one piece."""
    rows = len(data) // sum(widths)
    if rows * sum(widths) != len(data):
        sys.exit("a table has a part of a row")
    found, at = [], 0
    for w in widths:
        found.append(struct.unpack_from(f"<{rows}{'H' if w == 2 else 'I'}", data, at))
        at += rows * w
    return found


def sort(file, name, widths, keys):
    found = columns(file.read(name), widths)
    rows = list(zip(*found))
    ordered = sorted(rows, key=lambda r: [v for v, k in zip(r, keys) if k])
    if rows == ordered:
        return
    data = b""
    for w, values in zip(widths, zip(*ordered)):
        data += struct.pack(f"<{len(values)}{'H' if w == 2 else 'I'}", *values)
    file.write(name, data)
    print(f"{name[1:]} is in order now")


def main(path):
    file = File(path)
    pool = file.read("!_StringPool")
    if not pool or pool[3] & 0x80:
        sys.exit(f"{path} has no texts or more than 65535, which this does not read")
    texts, at = [b""], 0
    for (size, _) in struct.iter_unpack("<HH", pool[4:]):
        texts.append(file.read("!_StringData")[at : at + size])
        at += size
    sort(file, "!_Tables", [2], [True])
    sort(file, "!_Columns", [2] * 4, [True, True, False, False])
    tables = {}
    for of, n, _, kind in zip(*columns(file.read("!_Columns"), [2] * 4)):
        tables.setdefault(texts[of].decode(), []).append((n, kind))
    for name, all in tables.items():
        if file.read(f"!{name}"):
            kinds = [kind for _, kind in sorted(all)]
            widths = [2 if kind & TEXT or kind & 255 == 2 else 4 for kind in kinds]
            sort(file, f"!{name}", widths, [kind & KEY for kind in kinds])
    with open(path, "wb") as f:
        f.write(file.data)


main(sys.argv[1])
