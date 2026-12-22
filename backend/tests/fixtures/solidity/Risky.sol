// SPDX-License-Identifier: MIT
// Project-authored fixture: deliberately contains constructs the lexical rules report. Never deployed.
pragma solidity ^0.8.20;

contract Risky {
    address public owner = msg.sender;

    function drain(address payable to) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "failed");
    }

    function run(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok && block.timestamp > 0, "failed");
    }
}
