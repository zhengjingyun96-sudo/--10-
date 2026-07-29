import requests
import struct

class Reader:

    def __init__(self,data):
        self.data=data
        self.pos=0


    def read(self,n):

        result=self.data[
            self.pos:self.pos+n
        ]

        self.pos+=n

        return result


    def read_uint32(self):

        return struct.unpack(
            "<I",
            self.read(4)
        )[0]


    def read_uint64(self):

        return struct.unpack(
            "<Q",
            self.read(8)
        )[0]


    def read_varint(self):

        prefix=self.read(1)[0]

        if prefix < 0xfd:
            return prefix

        elif prefix == 0xfd:
            return struct.unpack(
                "<H",
                self.read(2)
            )[0]

        elif prefix == 0xfe:
            return struct.unpack(
                "<I",
                self.read(4)
            )[0]

        else:
            return struct.unpack(
                "<Q",
                self.read(8)
            )[0]

block_hash = "00000000000f33b81372ba355f552b1d2c43129021db418d7974a900bd181657"

url = (
    "https://mempool.space/testnet4/api/block/"
    + block_hash
    + "/raw"
)

raw = requests.get(url).content

print("Block size:", len(raw), "bytes")

def parse_header(reader):

    header={}


    header["version"] = (
        reader.read_uint32()
    )


    header["prev_hash"] = (
        reader.read(32)
        [::-1]
        .hex()
    )


    header["merkle_root"] = (
        reader.read(32)
        [::-1]
        .hex()
    )


    header["timestamp"] = (
        reader.read_uint32()
    )


    header["bits"] = (
        reader.read_uint32()
    )


    header["nonce"] = (
        reader.read_uint32()
    )


    return header

reader=Reader(raw)


header=parse_header(reader)


for k,v in header.items():
    print(k,":",v)

import hashlib


def hash256(data):

    return hashlib.sha256(
        hashlib.sha256(data)
        .digest()
    ).digest()


header_bytes=raw[:80]


calc_hash = hash256(
    header_bytes
)[::-1].hex()

print(f"Calculated block hash:{calc_hash}")

if str(calc_hash)==block_hash:
    print("pass")

tx_count = reader.read_varint()

print("Transaction count:",tx_count)

def parse_transaction(reader):

    start=reader.pos


    version=reader.read(4)


    marker=reader.read(1)


    if marker==b'\x00':

        flag=reader.read(1)

        segwit=True

    else:

        segwit=False

        reader.pos-=1



    vin_count=reader.read_varint()


    inputs=[]


    for i in range(vin_count):

        prev_txid=(
            reader.read(32)
            [::-1]
            .hex()
        )

        vout=reader.read_uint32()


        script_len=reader.read_varint()

        script=reader.read(
            script_len
        )


        sequence=reader.read(4)


        inputs.append({
            "txid":prev_txid,
            "vout":vout
        })


    vout_count=reader.read_varint()


    outputs=[]


    for i in range(vout_count):

        value=reader.read_uint64()


        script_len=reader.read_varint()


        script=reader.read(
            script_len
        )


        outputs.append({
            "value":value,
            "script":script.hex()
        })


    # witness

    if segwit:

        for i in range(vin_count):

            items=reader.read_varint()

            for j in range(items):

                size=reader.read_varint()

                reader.read(size)


    locktime=reader.read(4)


    end=reader.pos


    return {
        "size":end-start,
        "inputs":inputs,
        "outputs":outputs
    }

transactions=[]


for i in range(tx_count):

    tx=parse_transaction(reader)

    transactions.append(tx)


    print(
        "TX",
        i,
        "size:",
        tx["size"],
        "bytes"
    )
