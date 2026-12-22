// SPDX-License-Identifier: MIT
// Project Sentinel demonstration test. The same file runs against the vulnerable and the safe variant.
// test_preconditions must pass in both. test_claim passes only if the weakness is shown.
pragma solidity 0.8.30;

import {FeeSettings} from "../src/FeeSettings.sol";

contract Stranger {
    function change(FeeSettings settings) external {
        settings.setFee(9_999);
    }
}

contract ClaimTest {
    function test_preconditions() public {
        FeeSettings settings = new FeeSettings();
        Stranger stranger = new Stranger();
        require(settings.owner() == address(this), "the test contract is the owner");
        require(address(stranger) != settings.owner(), "the stranger is not the owner");
        settings.setFee(25);
        require(settings.feeBps() == 25, "the owner can set the fee");
    }

    function test_claim() public {
        FeeSettings settings = new FeeSettings();
        Stranger stranger = new Stranger();
        try stranger.change(settings) {} catch {}
        require(settings.feeBps() == 9_999, "SENTINEL_CLAIM_NOT_SHOWN");
    }
}
