// SPDX-License-Identifier: MIT
// Project Sentinel demonstration contract, written for this repository. Never deployed, holds no value.
pragma solidity 0.8.30;

/// The accounting of a trade at a fixed price, where the first trade of every block pays an extra fee in the coin the
/// trader pays with. As in common exchanges, a negative amount means "I pay exactly this", a positive one "I get
/// exactly this". No coin moves; the result says who would pay what.
contract BlockFeeMarket {
    uint256 public constant TOKENS_PER_ETH = 500_000;
    uint256 public constant FEE_BPS = 500;
    uint256 public constant MIN_TRADE = 0.005 ether; // smaller trades neither pay the fee nor use up the block

    uint256 public lastFeeBlock;

    function trade(bool payWithEth, int256 amount, uint256 maxPaid)
        external
        returns (uint256 paid, uint256 received, uint256 fee)
    {
        bool exactPaid = amount < 0;
        uint256 size = exactPaid ? uint256(-amount) : uint256(amount);
        // what the trader pays before the fee, in the coin of the fee, and its worth in the coin of the minimum
        uint256 payment = exactPaid ? size : payWithEth ? size / TOKENS_PER_ETH : size * TOKENS_PER_ETH;
        uint256 worth = payWithEth ? payment : payment / TOKENS_PER_ETH;

        if (block.number > lastFeeBlock && worth >= MIN_TRADE) {
            lastFeeBlock = block.number;
            fee = payment * FEE_BPS / 10_000;
        }

        if (exactPaid) {
            paid = size;
            received = payWithEth ? (size - fee) * TOKENS_PER_ETH : (size - fee) / TOKENS_PER_ETH;
        } else {
            received = size;
            paid = payment + fee;
        }
        require(paid <= maxPaid, "more than the trader allows");
    }
}
