#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::piv {

using Bytes = std::vector<std::uint8_t>;
using Challenge = std::array<std::uint8_t, 32>;
using P256PublicKey = std::array<std::uint8_t, 65>;
using Exchange = std::function<Bytes(std::span<const std::uint8_t>)>;

// Versioned domain-separation prefix signed ahead of the 32-byte random challenge:
//   message = "Pyloros PIV authentication v1\0" (30 bytes) || challenge (32 bytes)
inline constexpr std::string_view signing_context{"Pyloros PIV authentication v1\0", 30};
inline constexpr std::size_t message_size = signing_context.size() + 32;

// Generate a single-use 32-byte random challenge using OpenSSL's CSPRNG.
Challenge generate_challenge();

// Parse and validate an ECDSA P-256 (prime256v1) SubjectPublicKeyInfo PEM into
// canonical 65-byte uncompressed SEC1 format (0x04 || X || Y).
P256PublicKey read_public_key_pem(std::string_view pem);

// Validate raw 65-byte uncompressed SEC1 P-256 public key bytes.
P256PublicKey read_public_key_bytes(std::span<const std::uint8_t> bytes);

// Encode a validated P-256 public key as SubjectPublicKeyInfo PEM.
std::string write_public_key_pem(const P256PublicKey& key);

// Construct the exact 62-byte domain-separated message signed by the PIV token.
std::array<std::uint8_t, message_size> authentication_message(const Challenge& challenge);

// Build the short APDUs for selecting the PIV application and requesting an
// ECDSA P-256 (0x11) signature from slot 9E (Card Authentication).
Bytes build_select_command();
Bytes build_authenticate_command(const Challenge& challenge);

// Build read-only APDUs for reading slot 9E's X.509 Card Authentication
// certificate (NIST SP 800-73-4 GET DATA 5FC101) and Yubico PIV GET METADATA
// (00 F7 00 9E 00) fallback for bare keys without a stored certificate.
Bytes build_get_card_auth_cert_command();
Bytes build_get_slot_metadata_command();

// Strictly parse a PIV GENERAL AUTHENTICATE response (data || SW1 SW2) and
// return the unwrapped ASN.1 DER ECDSA P-256 signature bytes.
Bytes parse_authenticate_response(std::span<const std::uint8_t> response);

// Extract a validated P-256 public key from a reassembled slot 9E GET DATA
// (5FC101) payload or Yubico GET METADATA (00 F7 00 9E 00) payload.
P256PublicKey parse_card_auth_cert_response(std::span<const std::uint8_t> payload);
P256PublicKey parse_slot_metadata_response(std::span<const std::uint8_t> payload);

// Read-only export of slot 9E's ECDSA P-256 public key within one active card
// exchange: selects PIV, reads standard 5FC101 X.509 certificate, and falls
// back to read-only Yubico GET METADATA when 5FC101 returns 6A 82.
P256PublicKey export_public_key(const Exchange& exchange);

// Run SELECT PIV and GENERAL AUTHENTICATE (P-256, slot 9E) within one active
// card exchange and return the validated DER signature bytes.
Bytes sign_challenge(const Exchange& exchange, const Challenge& challenge);

// Independently verify a DER-encoded ECDSA P-256 signature over
// authentication_message(challenge) with SHA-256. Throws on any failure.
void verify_signature(const P256PublicKey& key, const Challenge& challenge,
                      std::span<const std::uint8_t> der_signature);

// Execute sign_challenge and verify_signature against the enrolled public key.
void authenticate(const Exchange& exchange, const P256PublicKey& key, const Challenge& challenge);

} // namespace pyloros::piv
