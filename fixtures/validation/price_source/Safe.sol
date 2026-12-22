// SPDX-License-Identifier: MIT
// Project Sentinel demonstration contract, written for this repository. Never deployed, holds no value.
pragma solidity 0.8.30;

interface IPriceSource {
    function price() external view returns (uint256);
}

/// The accounting of loans against several kinds of collateral. Each kind has a price source and a weight: the share of
/// its worth that may be borrowed. No coin moves; the numbers say who would owe and own what.
contract LoanBook {
    struct Kind {
        IPriceSource source;
        uint256 weight; // 18 decimals; 0 means that this kind no longer counts
    }

    address public immutable OWNER = msg.sender;
    Kind[] public kinds;
    mapping(address => mapping(uint256 => uint256)) public collateral;
    mapping(address => uint256) public debt;

    function addKind(IPriceSource source, uint256 weight) external {
        require(msg.sender == OWNER, "only the owner");
        kinds.push(Kind(source, weight));
    }

    function setWeight(uint256 kind, uint256 weight) external {
        require(msg.sender == OWNER, "only the owner");
        kinds[kind].weight = weight;
    }

    function deposit(uint256 kind, uint256 amount) external {
        require(kind < kinds.length && amount > 0, "unknown kind or nothing");
        collateral[msg.sender][kind] += amount;
    }

    function borrow(uint256 amount) external {
        debt[msg.sender] += amount;
        require(debt[msg.sender] <= borrowingPower(msg.sender), "not enough collateral");
    }

    /// Anybody may pay the debt of a borrower with too little collateral and take the collateral of one kind for it.
    function liquidate(address borrower, uint256 kind) external returns (uint256 paid, uint256 taken) {
        require(debt[borrower] > borrowingPower(borrower), "the loan is covered");
        paid = debt[borrower];
        taken = collateral[borrower][kind];
        debt[borrower] = 0;
        collateral[borrower][kind] = 0;
    }

    function borrowingPower(address borrower) public view returns (uint256 power) {
        for (uint256 i; i < kinds.length; i++) {
            uint256 amount = collateral[borrower][i];
            if (amount == 0 || kinds[i].weight == 0) continue;
            // A price that cannot be read counts as nothing. The price of this choice: a borrower whose real collateral
            // loses its price source can be liquidated, so the owner has to watch the sources.
            try kinds[i].source.price() returns (uint256 price) {
                power += amount * price / 1e18 * kinds[i].weight / 1e18;
            } catch {}
        }
    }
}
