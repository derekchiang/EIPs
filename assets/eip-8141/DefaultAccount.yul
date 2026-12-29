/// Source of `DEFAULT_ACCOUNT_CODE`, the code of the default account.
///
/// Clients run this code for `DEFAULT_ACCOUNT` and for the accounts that are delegated to it. It is never deployed, so
/// the object has no constructor: its code is the runtime code. `address()` is the account. `KEYSTORE` is a linker
/// symbol, which is replaced with the address of the Keystore of EIP-8571.
///
/// It is written in Yul because Solidity cannot emit the frame instructions, `SETSELFDELEGATE` and `VOUCH`.
/// Every failed check reverts without return data.
object "DefaultAccount" {
    code {
        // ---- Dispatch ----

        // `ENTRY_POINT` is a caller only in a frame transaction, so the frame instructions are available.
        if eq(caller(), 0xaa) {
            let frame := txParam(0x0a) // the index of the current frame
            if eq(frameParam(frame, 0x02), 1) { // a `VERIFY` frame, whose data is `auth`
                require(signedTransaction(0, calldatasize()))
                approve(frameParam(frame, 0x06)) // the allowed scope
            }
        }

        // The operations of the account itself, with a 1-byte selector
        if and(eq(caller(), address()), iszero(iszero(calldatasize()))) {
            switch byte(0, calldataload(0))
            case 0x00 { setDelegate() }
            case 0x01 { vouchOperation() }
        }

        // Calls from anyone, with a 4-byte selector
        let selector := shr(224, calldataload(0))
        switch selector
        case 0x1626ba7e { isValidSignature() }
        case 0x772f7882 { vouch() }
        // onERC721Received, onERC1155Received and onERC1155BatchReceived return their own selector.
        case 0x150b7a02 { returnSelector(selector) }
        case 0xf23a6e61 { returnSelector(selector) }
        case 0xbc197c81 { returnSelector(selector) }

        // Every other call succeeds and does nothing.
        stop()

        // ---- Functions of the account. None of them returns to the dispatch. ----

        /// 0x00 || delegate (20) || auth
        function setDelegate() {
            require(gt(calldatasize(), 20))
            let delegate := shr(96, calldataload(1))
            require(delegate)

            switch eq(delegate, 0x8141)
            case 1 {
                // The account answers to its rows from now on. `auth` must name its only one, a full key that signed.
                require(signedTransaction(21, sub(calldatasize(), 21)))
                mstore(0, shl(224, 0x46f6dce2)) // signerCount(address)
                mstore(4, address())
                require(staticcall(gas(), keystore(), 0, 36, 0, 64))
                require(eq(returndatasize(), 64))
                require(and(eq(mload(0), 1), eq(mload(32), 1)))
            }
            default { require(eq(calldatasize(), 21)) }

            // An account without code cannot execute `SETSELFDELEGATE`. The default code makes the write for it.
            if iszero(extcodesize(address())) { stop() }
            setSelfDelegate(delegate)
        }

        /// 0x01 || key (32) || value (32)
        function vouchOperation() {
            require(eq(calldatasize(), 65))
            setVouch(calldataload(1), calldataload(33))
            stop()
        }

        /// vouch(bytes32 key, bytes32 value, bytes auth)
        /// Anyone can submit it. The key signs the selector, `key` and `value`.
        function vouch() {
            let valid, offset, length := decodeAuth(68)
            require(valid)
            require(signedData(0, 68, offset, length))
            setVouch(calldataload(4), calldataload(36))
            stop()
        }

        /// isValidSignature(bytes32 hash, bytes auth)
        function isValidSignature() {
            let valid, offset, length := decodeAuth(36)
            if valid {
                if signedData(4, 32, offset, length) { returnSelector(0x1626ba7e) }
            }
            returnSelector(0xffffffff)
        }

        // ---- Keys. `auth` is the `length` bytes of calldata at `offset`. ----

        /// 1 if a full key of the account signed the current transaction, 0 otherwise
        function signedTransaction(offset, length) -> signed {
            mstore(0, shl(224, 0xf3971b05)) // authenticateTransaction(address,bytes)
            mstore(4, address())
            mstore(36, 0x40)
            mstore(68, length)
            signed := isFullKey(copyPadded(100, offset, length))
        }

        /// 1 if a full key of the account signed the `size` bytes of calldata at `start`, 0 otherwise
        function signedData(start, size, offset, length) -> signed {
            // keccak256(0x1900 || account || data)
            mstore(0, shl(240, 0x1900))
            mstore(2, shl(96, address()))
            calldatacopy(22, start, size)
            let message := keccak256(0, add(22, size))

            mstore(0, shl(224, 0x1b78af85)) // authenticate(address,bytes32,bytes)
            mstore(4, address())
            mstore(36, message)
            mstore(68, 0x60)
            mstore(100, length)
            signed := isFullKey(copyPadded(132, offset, length))
        }

        /// Asks the Keystore which key signed, with the first `size` bytes of memory as the calldata.
        /// A nonzero `id` with a zero `config` is a full key.
        function isFullKey(size) -> full {
            let ok := staticcall(gas(), keystore(), 0, size, 0, 64)
            if and(ok, eq(returndatasize(), 64)) {
                full := and(iszero(iszero(mload(0))), iszero(mload(32)))
            }
        }

        function keystore() -> a { a := linkersymbol("KEYSTORE") }

        // ---- Utilities ----

        function require(condition) {
            if iszero(condition) { revert(0, 0) }
        }

        /// Finds the last argument of a call, a `bytes`, whose head is at `head`. Bytes after it are ignored.
        function decodeAuth(head) -> valid, offset, length {
            offset := add(head, 64)
            if iszero(lt(calldatasize(), offset)) {
                length := calldataload(add(head, 32))
                valid := and(eq(calldataload(head), add(head, 28)), iszero(gt(length, sub(calldatasize(), offset))))
            }
        }

        /// Copies `length` bytes of calldata to the end of an ABI encoding, pads them with zeros to whole words and
        /// returns the size of the encoding.
        function copyPadded(to, offset, length) -> size {
            calldatacopy(to, offset, length)
            mstore(add(to, length), 0)
            size := add(to, and(add(length, 31), not(31)))
        }

        function returnSelector(s) {
            mstore(0, shl(224, s))
            return(0, 32)
        }

        // ---- Instructions that Yul has no name for. The first argument is the top of the stack. ----

        function txParam(param) -> value { value := verbatim_1i_1o(hex"b0", param) }
        function frameParam(frame, param) -> value { value := verbatim_2i_1o(hex"b3", frame, param) }
        function setVouch(key, value) { verbatim_2i_0o(hex"a5", key, value) }

        // `APPROVE` and `SETSELFDELEGATE` end the call.
        function approve(scope) {
            verbatim_3i_0o(hex"aa", 0, 0, scope)
            invalid()
        }
        function setSelfDelegate(delegate) {
            verbatim_1i_0o(hex"a7", delegate)
            invalid()
        }
    }
}
