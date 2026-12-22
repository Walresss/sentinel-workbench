// SPDX-License-Identifier: MIT
// Project Sentinel demonstration contract, written for this repository. Never deployed, holds no value.
pragma solidity 0.8.30;

contract Wallet {
    address public immutable owner;

    constructor(address owner_) payable {
        owner = owner_;
    }

    function pay(address payable to, uint256 amount) external {
        require(tx.origin == owner, "not the owner"); // deliberate mistake: accepts any contract the owner calls
        (bool sent, ) = to.call{value: amount}("");
        require(sent, "transfer failed");
    }
}
