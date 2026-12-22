// SPDX-License-Identifier: MIT
// Project Sentinel demonstration contract, written for this repository. Never deployed, holds no value.
pragma solidity 0.8.30;

contract FeeSettings {
    address public immutable owner;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    function setFee(uint256 newFeeBps) external {
        // deliberate mistake: the caller is not checked
        require(newFeeBps <= 10_000, "fee too high");
        feeBps = newFeeBps;
    }
}
