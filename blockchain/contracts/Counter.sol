// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CryptoAnchor {

    struct Anchor {
        bytes32 cbomHash;
        uint256 timestamp;
        address anchoredBy;
    }

    mapping(string => Anchor) private anchors;

    event HashAnchored(
        string indexed scanId,
        bytes32 indexed cbomHash,
        uint256 timestamp,
        address indexed anchoredBy
    );

    function anchorHash(
        string calldata scanId,
        bytes32 cbomHash
    ) external {

        require(bytes(scanId).length > 0, "Invalid scan ID");
        require(cbomHash != bytes32(0), "Invalid hash");

        anchors[scanId] = Anchor({
            cbomHash: cbomHash,
            timestamp: block.timestamp,
            anchoredBy: msg.sender
        });

        emit HashAnchored(
            scanId,
            cbomHash,
            block.timestamp,
            msg.sender
        );
    }

    function getAnchor(
        string calldata scanId
    )
        external
        view
        returns (
            bytes32 cbomHash,
            uint256 timestamp,
            address anchoredBy
        )
    {
        Anchor memory anchor = anchors[scanId];

        return (
            anchor.cbomHash,
            anchor.timestamp,
            anchor.anchoredBy
        );
    }

    function verifyHash(
        string calldata scanId,
        bytes32 cbomHash
    )
        external
        view
        returns (bool)
    {
        return anchors[scanId].cbomHash == cbomHash;
    }
}