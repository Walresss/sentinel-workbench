// SPDX-License-Identifier: MIT
// Project Sentinel demonstration test. The same file runs against the vulnerable and the safe variant.
// test_preconditions must pass in both. test_claim passes only if the weakness is shown.
pragma solidity 0.8.30;

import {BlockFeeMarket} from "../src/BlockFeeMarket.sol";

contract ClaimTest {
    int256 private constant DUST = -0.005 ether; // 0.005 tokens, worth 0.00000001 ether

    function test_preconditions() public {
        BlockFeeMarket market = new BlockFeeMarket();
        (,, uint256 tooSmall) = market.trade(true, -0.004 ether, type(uint256).max);
        require(tooSmall == 0 && market.lastFeeBlock() == 0, "a trade below the minimum does not use up the block");
        (,, uint256 fee) = market.trade(true, -10 ether, type(uint256).max);
        require(fee == 0.5 ether, "the first real trade of the block pays 5 %");
    }

    function test_claim() public {
        BlockFeeMarket market = new BlockFeeMarket();
        market.trade(false, DUST, type(uint256).max);
        (,, uint256 fee) = market.trade(true, -10 ether, type(uint256).max);
        require(fee == 0, "SENTINEL_CLAIM_NOT_SHOWN");
    }
}
