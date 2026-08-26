// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract CryptoScanAnchor {

    struct Anchor {
        bytes32 scanHash;
        uint256 timestamp;
        address submitter;
    }

    mapping(bytes32 => Anchor) private anchors;

    event ScanAnchored(
        bytes32 indexed scanId,
        bytes32 indexed scanHash,
        uint256 timestamp,
        address submitter
    );

    function anchorScan(
        bytes32 scanId,
        bytes32 scanHash
    ) external {

        require(scanId != bytes32(0), "Invalid scan ID");
        require(scanHash != bytes32(0), "Invalid scan hash");

        require(
            anchors[scanId].timestamp == 0,
            "Scan already anchored"
        );

        anchors[scanId] = Anchor({
            scanHash: scanHash,
            timestamp: block.timestamp,
            submitter: msg.sender
        });

        emit ScanAnchored(
            scanId,
            scanHash,
            block.timestamp,
            msg.sender
        );
    }

    function verifyScan(
        bytes32 scanId,
        bytes32 scanHash
    ) external view returns (bool) {

        Anchor memory anchor = anchors[scanId];

        if (anchor.timestamp == 0) {
            return false;
        }

        return anchor.scanHash == scanHash;
    }

    function getAnchor(
        bytes32 scanId
    )
        external
        view
        returns (
            bytes32 scanHash,
            uint256 timestamp,
            address submitter
        )
    {
        Anchor memory anchor = anchors[scanId];

        return (
            anchor.scanHash,
            anchor.timestamp,
            anchor.submitter
        );
    }
}