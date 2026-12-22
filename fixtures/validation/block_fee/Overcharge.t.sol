// SPDX-License-Identifier: MIT
// Project Sentinel demonstration test. The same file runs against the vulnerable and the safe variant.
// test_preconditions must pass in both. test_claim passes only if the weakness is shown.
pragma solidity 0.8.30;

import {BlockFeeMarket} from "../src/BlockFeeMarket.sol";

contract ClaimTest {
    int256 private constant WANTED = 10_000 ether; // tokens worth 0.02 ether

    function test_preconditions() public {
        // Paying exactly 0.02 ether costs 0.02 ether, 5 % of it is the fee, and the rest buys tokens.
        (uint256 paid, uint256 received, uint256 fee) = new BlockFeeMarket().trade(true, -0.02 ether, 0.02 ether);
        require(paid == 0.02 ether && fee == 0.001 ether, "the fee is 5 % of the payment");
        require(received == 9_500 ether, "the rest is traded at the fixed price");
    }

    function test_claim() public {
        // The same trade, asked for by the tokens wanted. An honest price is 0.021 ether.
        (uint256 paid,, uint256 fee) = new BlockFeeMarket().trade(true, WANTED, type(uint256).max);
        bool refused;
        try new BlockFeeMarket().trade(true, WANTED, 0.03 ether) {} catch {
            refused = true; // a trader with a limit cannot trade at all
        }
        require(fee == 500 ether && paid == 500.02 ether && refused, "SENTINEL_CLAIM_NOT_SHOWN");
    }
}
