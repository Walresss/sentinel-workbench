// SPDX-License-Identifier: MIT
// Project-authored fixture: none of the lexical rules applies. tx.origin and selfdestruct( in comments do not count.
pragma solidity 0.8.24;

contract Safe {
    string public constant NOTE = "delegatecall and block.timestamp inside a string do not count";
    uint256 public total;

    function add(uint256 amount) external returns (uint256) {
        total += amount;
        return total;
    }
}
