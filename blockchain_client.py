from web3 import Web3


# ============================================================
# HARDHAT LOCAL BLOCKCHAIN
# ============================================================

RPC_URL = "http://127.0.0.1:8545"

CONTRACT_ADDRESS = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"

# Hardhat Account #0
PRIVATE_KEY = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)


# ============================================================
# CONNECT TO BLOCKCHAIN
# ============================================================

w3 = Web3(
    Web3.HTTPProvider(RPC_URL)
)

if not w3.is_connected():
    raise RuntimeError(
        "Could not connect to Hardhat node at "
        + RPC_URL
    )


# ============================================================
# CONTRACT ABI
# ============================================================

ABI = [
    {
        "inputs": [
            {
                "internalType": "bytes32",
                "name": "scanId",
                "type": "bytes32"
            },
            {
                "internalType": "bytes32",
                "name": "scanHash",
                "type": "bytes32"
            }
        ],
        "name": "anchorScan",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },

    {
        "inputs": [
            {
                "internalType": "bytes32",
                "name": "scanId",
                "type": "bytes32"
            },
            {
                "internalType": "bytes32",
                "name": "scanHash",
                "type": "bytes32"
            }
        ],
        "name": "verifyScan",
        "outputs": [
            {
                "internalType": "bool",
                "name": "",
                "type": "bool"
            }
        ],
        "stateMutability": "view",
        "type": "function"
    },

    {
        "inputs": [
            {
                "internalType": "bytes32",
                "name": "scanId",
                "type": "bytes32"
            }
        ],
        "name": "getAnchor",
        "outputs": [
            {
                "internalType": "bytes32",
                "name": "scanHash",
                "type": "bytes32"
            },
            {
                "internalType": "uint256",
                "name": "timestamp",
                "type": "uint256"
            },
            {
                "internalType": "address",
                "name": "submitter",
                "type": "address"
            }
        ],
        "stateMutability": "view",
        "type": "function"
    }
]


# ============================================================
# CONTRACT INSTANCE
# ============================================================

contract = w3.eth.contract(
    address=Web3.to_checksum_address(
        CONTRACT_ADDRESS
    ),
    abi=ABI
)


# ============================================================
# ACCOUNT
# ============================================================

account = w3.eth.account.from_key(
    PRIVATE_KEY
)


# ============================================================
# ANCHOR SCAN
# ============================================================

def anchor_scan(scan_id, scan_hash):

    scan_id_bytes = Web3.keccak(
        text=str(scan_id)
    )

    scan_hash_bytes = Web3.keccak(
        text=str(scan_hash)
    )

    nonce = w3.eth.get_transaction_count(
        account.address
    )

    transaction = contract.functions.anchorScan(
        scan_id_bytes,
        scan_hash_bytes
    ).build_transaction(
        {
            "from": account.address,
            "nonce": nonce,
            "gas": 500000,
            "gasPrice": w3.eth.gas_price,
            "chainId": w3.eth.chain_id
        }
    )

    # Sign transaction locally
    signed_transaction = account.sign_transaction(
        transaction
    )

    # Send REAL blockchain transaction
    tx_hash = w3.eth.send_raw_transaction(
        signed_transaction.raw_transaction
    )

    # Wait for confirmation
    receipt = w3.eth.wait_for_transaction_receipt(
        tx_hash
    )

    return {
        "txHash": tx_hash.hex(),
        "blockNumber": receipt.blockNumber,
        "contractAddress": CONTRACT_ADDRESS,
        "status": receipt.status
    }


# ============================================================
# VERIFY SCAN
# ============================================================

def verify_scan(scan_id, scan_hash):

    scan_id_bytes = Web3.keccak(
        text=str(scan_id)
    )

    scan_hash_bytes = Web3.keccak(
        text=str(scan_hash)
    )

    result = contract.functions.verifyScan(
        scan_id_bytes,
        scan_hash_bytes
    ).call()

    return result