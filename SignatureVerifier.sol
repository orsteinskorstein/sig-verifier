// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SignatureVerifier
/// @notice Verifies ECDSA signatures over typed webhook payloads and tracks nonces.
/// @dev The contract is self-contained and targets solc 0.8.20 or newer.
contract SignatureVerifier {
    /// @notice Typed payload signed by an authorized webhook sender.
    struct TypedPayload {
        address signer;
        uint256 chainId;
        uint256 nonce;
        uint256 issuedAt;
        uint256 deadline;
        bytes32 bodyHash;
    }

    bytes32 public constant DOMAIN_TYPEHASH = keccak256(
        'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'
    );
    bytes32 public constant TYPED_PAYLOAD_TYPEHASH = keccak256(
        'TypedPayload(address signer,uint256 chainId,uint256 nonce,uint256 issuedAt,uint256 deadline,bytes32 bodyHash)'
    );
    bytes32 public constant DOMAIN_NAME_HASH = keccak256('SignatureVerifier');
    bytes32 public constant DOMAIN_VERSION_HASH = keccak256('1');
    bytes2 public constant EIP191_PREFIX = 0x1901;

    uint256 public immutable deploymentChainId;
    bytes32 public immutable domainSeparator;

    address public owner;
    bool public paused;
    uint256 public totalConsumed;

    mapping(address => bool) public authorizedSigners;
    mapping(address => mapping(uint256 => bool)) private _usedNonces;
    mapping(address => uint256) public lastConsumedNonce;

    event OwnerChanged(address indexed previousOwner, address indexed newOwner);
    event SignerUpdated(address indexed signer, bool allowed);
    event ContractPaused(address indexed account);
    event ContractUnpaused(address indexed account);
    event PayloadVerified(address indexed signer, uint256 indexed nonce, bytes32 digest);
    event NonceConsumed(address indexed signer, uint256 indexed nonce, bytes32 digest);

    error NotOwner();
    error ContractIsPaused();
    error ZeroAddress();
    error InvalidSignature();
    error InvalidChainId(uint256 expected, uint256 actual);
    error DeadlineExpired(uint256 deadline, uint256 timestamp);
    error UnauthorizedSigner(address signer);
    error NonceAlreadyUsed(address signer, uint256 nonce);
    error NonceOutOfOrder(address signer, uint256 nonce, uint256 minimum);
    error EmptyBatch();
    error BatchLengthMismatch();
    error InvalidRecoveryId(uint8 v);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractIsPaused();
        _;
    }

    /// @notice Deploys the verifier and sets the initial owner.
    /// @param initialOwner Address allowed to manage signers and pause state.
    constructor(address initialOwner) {
        if (initialOwner == address(0)) revert ZeroAddress();
        owner = initialOwner;
        deploymentChainId = block.chainid;
        domainSeparator = _buildDomainSeparator();
        emit OwnerChanged(address(0), initialOwner);
    }

    /// @notice Recovers the signer for a raw digest.
    /// @param hash Digest that was signed.
    /// @param v Recovery id, accepted as 0/1 or 27/28.
    /// @param r Signature r value.
    /// @param s Signature s value.
    /// @return recovered Signer address, or zero when recovery fails.
    function recover(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public pure returns (address recovered) {
        if (v < 27) {
            v += 27;
        }
        if (v != 27 && v != 28) {
            return address(0);
        }
        recovered = ecrecover(hash, v, r, s);
    }

    /// @notice Checks a raw digest against the authorized signer set.
    /// @param hash Digest that was signed.
    /// @param v Recovery id.
    /// @param r Signature r value.
    /// @param s Signature s value.
    /// @return valid True when recovery succeeds and the signer is authorized.
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public view returns (bool valid) {
        if (paused) return false;
        address recovered = recover(hash, v, r, s);
        if (recovered == address(0)) return false;
        return authorizedSigners[recovered];
    }

    /// @notice Hashes the typed payload fields without the domain separator.
    /// @param payload Typed webhook payload.
    /// @return structHash Hash of the payload fields.
    function hashTypedPayload(TypedPayload calldata payload) public pure returns (bytes32 structHash) {
        structHash = _hashTypedPayload(payload);
    }

    /// @notice Builds the EIP-712 digest for a typed payload.
    /// @param payload Typed webhook payload.
    /// @return digest Digest signed by the payload signer.
    function digestTypedPayload(TypedPayload calldata payload) public view returns (bytes32 digest) {
        digest = _digest(payload);
    }

    /// @notice View-only preflight check for a typed payload.
    /// @dev Does not spend the nonce. Use verifyAndConsume for state changes.
    /// @param payload Typed webhook payload.
    /// @param v Recovery id.
    /// @param r Signature r value.
    /// @param s Signature s value.
    /// @return valid True when all checks pass and the nonce is still unused.
    function verifyTyped(
        TypedPayload calldata payload,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public view returns (bool valid) {
        valid = _verifyTyped(payload, v, r, s);
    }

    /// @notice Verifies a typed payload and marks its nonce as used.
    /// @param payload Typed webhook payload.
    /// @param v Recovery id.
    /// @param r Signature r value.
    /// @param s Signature s value.
    /// @return valid True when the nonce was consumed.
    function verifyAndConsume(
        TypedPayload calldata payload,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external whenNotPaused returns (bool valid) {
        if (payload.signer == address(0)) revert ZeroAddress();
        if (payload.chainId != deploymentChainId) revert InvalidChainId(deploymentChainId, payload.chainId);
        if (block.timestamp > payload.deadline) revert DeadlineExpired(payload.deadline, block.timestamp);
        if (!authorizedSigners[payload.signer]) revert UnauthorizedSigner(payload.signer);
        if (payload.nonce <= lastConsumedNonce[payload.signer]) {
            revert NonceOutOfOrder(payload.signer, payload.nonce, lastConsumedNonce[payload.signer] + 1);
        }
        if (_usedNonces[payload.signer][payload.nonce]) revert NonceAlreadyUsed(payload.signer, payload.nonce);
        bytes32 digest = _digest(payload);
        if (recover(digest, v, r, s) != payload.signer) revert InvalidSignature();
        _usedNonces[payload.signer][payload.nonce] = true;
        lastConsumedNonce[payload.signer] = payload.nonce;
        totalConsumed += 1;
        emit PayloadVerified(payload.signer, payload.nonce, digest);
        emit NonceConsumed(payload.signer, payload.nonce, digest);
        return true;
    }

    /// @notice Batch preflight for raw digests.
    /// @param hashes Signed digests.
    /// @param v Recovery ids.
    /// @param r Signature r values.
    /// @param s Signature s values.
    /// @return results One result per digest.
    function batchVerify(
        bytes32[] calldata hashes,
        uint8[] calldata v,
        bytes32[] calldata r,
        bytes32[] calldata s
    ) external view returns (bool[] memory results) {
        uint256 length = hashes.length;
        if (length == 0) revert EmptyBatch();
        if (v.length != length || r.length != length || s.length != length) revert BatchLengthMismatch();
        results = new bool[](length);
        for (uint256 i = 0; i < length; i++) {
            results[i] = verify(hashes[i], v[i], r[i], s[i]);
        }
    }

    /// @notice Batch preflight for typed payloads.
    /// @param payloads Typed webhook payloads.
    /// @param v Recovery ids.
    /// @param r Signature r values.
    /// @param s Signature s values.
    /// @return results One result per payload.
    function batchVerifyTyped(
        TypedPayload[] calldata payloads,
        uint8[] calldata v,
        bytes32[] calldata r,
        bytes32[] calldata s
    ) external view returns (bool[] memory results) {
        uint256 length = payloads.length;
        if (length == 0) revert EmptyBatch();
        if (v.length != length || r.length != length || s.length != length) revert BatchLengthMismatch();
        results = new bool[](length);
        for (uint256 i = 0; i < length; i++) {
            results[i] = _verifyTyped(payloads[i], v[i], r[i], s[i]);
        }
    }

    /// @notice Returns nonce and authorization state for a signer.
    /// @param signer Signer address to inspect.
    /// @return authorized Whether the signer may authorize payloads.
    /// @return lastNonce Last nonce consumed by the signer.
    /// @return hasActivity True when the signer is authorized or has consumed a nonce.
    function getSignerState(address signer)
        external
        view
        returns (bool authorized, uint256 lastNonce, bool hasActivity)
    {
        authorized = authorizedSigners[signer];
        lastNonce = lastConsumedNonce[signer];
        hasActivity = lastNonce != 0 || authorized;
    }

    /// @notice Checks whether a signer nonce has already been consumed.
    /// @param signer Signer address.
    /// @param nonce Nonce to inspect.
    /// @return used True when the nonce was consumed.
    function isNonceUsed(address signer, uint256 nonce) external view returns (bool used) {
        used = _usedNonces[signer][nonce];
    }

    /// @notice Adds or removes an authorized signer.
    /// @param signer Signer address.
    /// @param allowed New authorization state.
    function setSigner(address signer, bool allowed) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        authorizedSigners[signer] = allowed;
        emit SignerUpdated(signer, allowed);
    }

    /// @notice Adds or removes multiple authorized signers.
    /// @param signers Signer addresses.
    /// @param allowed New authorization state for each signer.
    function setSigners(address[] calldata signers, bool allowed) external onlyOwner {
        uint256 length = signers.length;
        if (length == 0) revert EmptyBatch();
        for (uint256 i = 0; i < length; i++) {
            address signer = signers[i];
            if (signer == address(0)) revert ZeroAddress();
            authorizedSigners[signer] = allowed;
            emit SignerUpdated(signer, allowed);
        }
    }

    /// @notice Pauses verification and nonce consumption.
    function pause() external onlyOwner {
        paused = true;
        emit ContractPaused(msg.sender);
    }

    /// @notice Resumes verification and nonce consumption.
    function unpause() external onlyOwner {
        paused = false;
        emit ContractUnpaused(msg.sender);
    }

    /// @notice Transfers ownership to a new address.
    /// @param newOwner New owner address.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address previousOwner = owner;
        owner = newOwner;
        emit OwnerChanged(previousOwner, newOwner);
    }

    /// @notice Returns the current domain separator.
    /// @return separator Current EIP-712 domain separator.
    function currentDomainSeparator() external view returns (bytes32 separator) {
        separator = domainSeparator;
    }

    /// @dev Builds the EIP-712 domain separator for this deployment.
    function _buildDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                DOMAIN_NAME_HASH,
                DOMAIN_VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    /// @dev Hashes typed payload fields.
    function _hashTypedPayload(TypedPayload calldata payload) internal pure returns (bytes32 structHash) {
        structHash = keccak256(
            abi.encode(
                TYPED_PAYLOAD_TYPEHASH,
                payload.signer,
                payload.chainId,
                payload.nonce,
                payload.issuedAt,
                payload.deadline,
                payload.bodyHash
            )
        );
    }

    /// @dev Builds the EIP-712 digest for a typed payload.
    function _digest(TypedPayload calldata payload) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(EIP191_PREFIX, domainSeparator, _hashTypedPayload(payload)));
    }

    /// @dev Shared view-only verification path for typed payloads.
    function _verifyTyped(
        TypedPayload calldata payload,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal view returns (bool valid) {
        if (paused) return false;
        if (payload.signer == address(0)) return false;
        if (payload.chainId != deploymentChainId) return false;
        if (!authorizedSigners[payload.signer]) return false;
        if (block.timestamp > payload.deadline) return false;
        if (payload.nonce <= lastConsumedNonce[payload.signer]) return false;
        if (_usedNonces[payload.signer][payload.nonce]) return false;
        bytes32 digest = _digest(payload);
        return recover(digest, v, r, s) == payload.signer;
    }
}
