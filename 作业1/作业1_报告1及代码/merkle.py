import hashlib
import struct
import requests

# =========================
# SHA256 double hash
# =========================

def hash256(data):
    return hashlib.sha256(
        hashlib.sha256(data).digest()
    ).digest()



# =========================
# Byte Reader
# =========================

class Reader:

    def __init__(self, data):

        self.data = data
        self.pos = 0


    def read(self, n):

        result = self.data[
            self.pos:self.pos+n
        ]

        self.pos += n

        return result


    def tell(self):

        return self.pos



    def read_varint(self):

        prefix = self.read(1)[0]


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



# =========================
# 解析交易
# 同时生成 non-witness TX
# =========================


def parse_transaction(reader):


    start = reader.tell()


    # version

    version = reader.read(4)



    # 判断 SegWit

    marker_flag = reader.data[
        reader.pos:
        reader.pos+2
    ]


    segwit = False


    if marker_flag == b'\x00\x01':

        segwit = True

        reader.read(2)



    # 保存 non-witness transaction

    tx_no_witness = bytearray()


    tx_no_witness += version



    # 如果 SegWit

    if not segwit:

        pass

    else:

        pass



    # input count

    vin_start = reader.tell()

    vin_count = reader.read_varint()


    vin_bytes = reader.data[
        vin_start:
        reader.tell()
    ]


    tx_no_witness += vin_bytes



    # inputs

    for i in range(vin_count):

        tx_no_witness += reader.read(32)

        tx_no_witness += reader.read(4)


        script_len_pos = reader.tell()


        script_len = reader.read_varint()


        tx_no_witness += reader.data[
            script_len_pos:
            reader.tell()
        ]


        script = reader.read(script_len)

        tx_no_witness += script


        sequence = reader.read(4)

        tx_no_witness += sequence



    # outputs

    vout_start = reader.tell()


    vout_count = reader.read_varint()


    tx_no_witness += reader.data[
        vout_start:
        reader.tell()
    ]



    for i in range(vout_count):

        tx_no_witness += reader.read(8)


        script_len_pos = reader.tell()


        script_len = reader.read_varint()


        tx_no_witness += reader.data[
            script_len_pos:
            reader.tell()
        ]


        script = reader.read(script_len)


        tx_no_witness += script



    # witness部分跳过

    if segwit:

        for i in range(vin_count):

            items = reader.read_varint()


            for j in range(items):

                size = reader.read_varint()

                reader.read(size)



    # locktime

    locktime = reader.read(4)


    tx_no_witness += locktime



    end = reader.tell()


    raw_tx = reader.data[
        start:end
    ]


    return raw_tx, bytes(tx_no_witness)



# =========================
# Merkle Tree
# =========================


def merkle_parent(left,right):

    return hash256(
        left + right
    )



def calc_merkle_root(txids):


    level = txids


    while len(level)>1:


        new_level=[]


        for i in range(
            0,
            len(level),
            2
        ):


            left = level[i]


            if i+1 < len(level):

                right = level[i+1]

            else:

                # Bitcoin规则
                # 奇数复制最后一个

                right = left



            parent = merkle_parent(
                left,
                right
            )


            new_level.append(parent)



        level = new_level


    return level[0]



# =========================
# Main
# =========================


block_hash = "00000000000f33b81372ba355f552b1d2c43129021db418d7974a900bd181657"

url = (
    "https://mempool.space/testnet4/api/block/"
    + block_hash
    + "/raw"
)

block = requests.get(url).content


reader = Reader(block)



# 跳过80 byte header

header = reader.read(80)



# header merkle root

header_merkle = header[36:68]


header_merkle = (
    header_merkle[::-1]
    .hex()
)


print(
    "Header Merkle Root:"
)

print(
    header_merkle
)



# transaction数量

tx_count = reader.read_varint()


print()

print(
    "Transaction Count:",
    tx_count
)



txids=[]



for i in range(tx_count):


    raw_tx, tx_without_witness = parse_transaction(
        reader
    )


    # TXID计算
    txid = hash256(
        tx_without_witness
    )


    # Merkle使用little endian

    txids.append(
        txid
    )


    print()

    print(
        "TX",
        i
    )


    print(
        "Size:",
        len(raw_tx),
        "bytes"
    )


    print(
        "TXID:",
        txid[::-1].hex()
    )



# 计算Merkle Root


root = calc_merkle_root(
    txids
)



print()
print(
    "Calculated Merkle Root:"
)


print(
    root[::-1].hex()
)



print()


if root[::-1].hex()==header_merkle:

    print(
        "=========="
    )

    print(
        "MERKLE ROOT MATCH"
    )

    print(
        "=========="
    )

else:

    print(
        "MERKLE ROOT ERROR"
    )
