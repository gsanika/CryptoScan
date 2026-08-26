import { network } from "hardhat";

const { ethers } = await network.connect();

const anchor = await ethers.deployContract("CryptoScanAnchor");

await anchor.waitForDeployment();

console.log("CryptoScanAnchor deployed to:");
console.log(await anchor.getAddress());