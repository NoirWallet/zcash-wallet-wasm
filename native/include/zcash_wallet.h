#ifndef ZCASH_WALLET_H
#define ZCASH_WALLET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *ptr;
    size_t len;
} ZcashWalletBuffer;

/* The bytes are valid during the callback. Return 0 after storing a voting
 * checkpoint or accepting a wallet snapshot. Revision 0 identifies a wallet
 * snapshot. A revision-0 snapshot is passed in one piece before a transaction is
 * submitted, so the callback must have persisted it before it returns 0.
 */
typedef int32_t (*ZcashWalletCheckpoint)(const uint8_t *bytes, size_t len,
                                        uint64_t revision, void *context);

uint32_t zcash_wallet_abi_version(void);

/* Pass 0 for wallet_open and for methods that do not use a wallet.
 * Open, call, and close each wallet on the same background thread.
 * A checkpoint runs synchronously on that thread and must not reenter the SDK.
 *
 * Methods that can submit a transaction require a checkpoint. Without one they
 * fail with CHECKPOINT_REQUIRED before doing any work and nothing is sent; if the callback returns
 * non-zero the call fails with CHECKPOINT_REJECTED and nothing is sent. A panic
 * after the snapshot is accepted returns SESSION_POISONED with
 * "may_have_broadcast": true, so the caller knows to reconcile before retrying.
 * The requirement is process-wide: once a wallet has been opened, every later
 * submission in that process needs a checkpoint callback.
 *
 * Release every response with zcash_wallet_buffer_free.
 */
ZcashWalletBuffer zcash_wallet_call(uint64_t wallet, const uint8_t *json,
                                   size_t len, ZcashWalletCheckpoint checkpoint,
                                   void *context);
void zcash_wallet_buffer_free(ZcashWalletBuffer buffer);

#ifdef __cplusplus
}
#endif
#endif
