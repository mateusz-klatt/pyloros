#include "emv_legacy_digest.hpp"

#include <openssl/evp.h>

namespace pyloros::emv::detail {

int legacy_rsa_digest(std::span<const std::uint8_t> data, std::span<std::uint8_t, 20> digest)
{
    // EMV Book 2 specifies SHA-1 for these RSA certificate and proof formats.
    return EVP_Digest(data.data(), data.size(), digest.data(), nullptr, EVP_sha1(), nullptr);
}

} // namespace pyloros::emv::detail
