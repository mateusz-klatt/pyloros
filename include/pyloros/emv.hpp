#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::emv {

using Bytes = std::vector<std::uint8_t>;
using Challenge = std::array<std::uint8_t, 4>;
using Exchange = std::function<Bytes(std::span<const std::uint8_t>)>;

enum class Profile { mastercard_cda, visa_fdda };

struct RsaPublicKey {
    Bytes modulus;
    Bytes exponent;
    bool operator==(const RsaPublicKey&) const = default;
};

int rsa_key_bits(const RsaPublicKey& key);

using AuthorityLookup = std::function<RsaPublicKey(Profile, std::span<const std::uint8_t>)>;
using ProfileCheck = std::function<void(Profile)>;

struct RsaCertificate {
    Bytes signature;
    Bytes remainder;
    Bytes exponent;
};

struct CertificateChain {
    RsaCertificate issuer;
    RsaCertificate card;
    Bytes account_number;
    Bytes static_data;
};

struct Proof {
    Profile profile;
    Bytes signature;
    Bytes card_authentication_data;
};

struct ExtractedKey {
    Profile profile;
    RsaPublicKey public_key;
};

// Recover and check the signatures of an archived RSA certificate chain for
// the demo. This does not evaluate certificate expiration or revocation.
RsaPublicKey recover_card_key(const RsaPublicKey& authority, const CertificateChain& chain);

std::string write_public_key(const RsaPublicKey& key);
RsaPublicKey read_public_key(std::string_view pem);

// Verify possession against a key enrolled separately and a challenge issued
// by the verifier. For CDA this verifies the signature, including the signed
// transaction digest, without requiring the original payment transcript.
void verify_challenge(const RsaPublicKey& key, const Challenge& challenge, const Proof& proof);

// Also check the CDA transaction digest against the exact first-AC session.
void verify_cda(const RsaPublicKey& key, const Challenge& challenge, const Proof& proof,
                std::span<const std::uint8_t> transaction_data, std::uint8_t cryptogram_type);

// The exchange runs in one reader session and returns data plus a status word.
RsaPublicKey demo_authority(Profile profile, std::span<const std::uint8_t> index);
RsaPublicKey extract_public_key(const Exchange& exchange, const Challenge& challenge,
                              const AuthorityLookup& lookup = demo_authority);
ExtractedKey extract_key(const Exchange& exchange, const Challenge& challenge,
                         const AuthorityLookup& lookup = demo_authority);
Proof request_proof(const Exchange& exchange, const Challenge& challenge,
                    const AuthorityLookup& lookup = demo_authority);
// Collect a Mastercard CDA or Visa fDDA proof without performing CA chain
// verification on the reader. The caller must verify the returned proof
// against a locally enrolled ICC public key with verify_challenge().
// If supplied, check_profile may throw after directory lookup and before
// application selection. A rejection terminates the entire exchange.
Proof collect_proof(const Exchange& exchange, const Challenge& challenge,
                    const ProfileCheck& check_profile = {});

} // namespace pyloros::emv
