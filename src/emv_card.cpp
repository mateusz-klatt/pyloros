#include "pyloros/emv.hpp"
#include "emv_demo_parameters.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <stdexcept>

namespace pyloros::emv {
namespace {

using View = std::span<const std::uint8_t>;
using Fields = std::map<unsigned, Bytes>;

constexpr std::array<std::uint8_t, 5> visa_rid{0xa0, 0, 0, 0, 3};
constexpr std::array<std::uint8_t, 5> mastercard_rid{0xa0, 0, 0, 0, 4};
constexpr std::array<std::uint8_t, 14> ppse{
    '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F', '0', '1'};

// Mastercard M/Chip Payment System Public Keys.
constexpr std::string_view mastercard_05 =
    "B8048ABC30C90D976336543E3FD7091C8FE4800DF820ED55E7E94813ED00555B"
    "573FECA3D84AF6131A651D66CFF4284FB13B635EDD0EE40176D8BF04B7FD1C7B"
    "ACF9AC7327DFAA8AA72D10DB3B8E70B2DDD811CB4196525EA386ACC33C0D9D45"
    "75916469C4E4F53E8E1C912CC618CB22DDE7C3568E90022E6BBA770202E4522A"
    "2DD623D180E215BD1D1507FE3DC90CA310D27B3EFCCD8F83DE3052CAD1E48938"
    "C68D095AAC91B5F37E28BB49EC7ED597";

constexpr std::string_view mastercard_06 =
    "CB26FC830B43785B2BCE37C81ED334622F9622F4C89AAE641046B2353433883F"
    "307FB7C974162DA72F7A4EC75D9D657336865B8D3023D3D645667625C9A07A6B"
    "7A137CF0C64198AE38FC238006FB2603F41F4F3BB9DA1347270F2F5D8C606E42"
    "0958C5F7D50A71DE30142F70DE468889B5E3A08695B938A50FC980393A9CBCE4"
    "4AD2D64F630BB33AD3F5F5FD495D31F37818C1D94071342E07F1BEC2194F6035"
    "BA5DED3936500EB82DFDA6E8AFB655B1EF3D0D7EBF86B66DD9F29F6B1D324FE8"
    "B26CE38AB2013DD13F611E7A594D675C4432350EA244CC34F3873CBA06592987"
    "A1D7E852ADC22EF5A2EE28132031E48F74037E3B34AB747F";

// Archived Visa production key, as published by EFTlab.
constexpr std::string_view visa_08 =
    "D9FD6ED75D51D0E30664BD157023EAA1FFA871E4DA65672B863D255E81E137A5"
    "1DE4F72BCC9E44ACE12127F87E263D3AF9DD9CF35CA4A7B01E907000BA85D249"
    "54C2FCA3074825DDD4C0C8F186CB020F683E02F2DEAD3969133F06F7845166AC"
    "EB57CA0FC2603445469811D293BFEFBAFAB57631B3DD91E796BF850A25012F1A"
    "E38F05AA5C4D6D03B1DC2E568612785938BBC9B3CD3A910C1DA55A5A9218ACE0"
    "F7A21287752682F15832A678D6E1ED0B";

// Worldpay EMV Network Keys (Production).
constexpr std::string_view visa_09 =
    "9D912248DE0A4E39C1A7DDE3F6D2588992C1A4095AFBD1824D1BA74847F2BC49"
    "26D2EFD904B4B54954CD189A54C5D1179654F8F9B0D2AB5F0357EB642FEDA95D"
    "3912C6576945FAB897E7062CAA44A4AA06B8FE6E3DBA18AF6AE3738E30429EE9"
    "BE03427C9D64F695FA8CAB4BFE376853EA34AD1D76BFCAD15908C077FFE6DC55"
    "21ECEF5D278A96E26F57359FFAEDA19434B937F1AD999DC5C41EB11935B44C18"
    "100E857F431A4A5A6BB65114F174C2D7B59FDF237D6BB1DD0916E644D709DED5"
    "6481477C75D95CDD68254615F7740EC07F330AC5D67BCD75BF23D28A140826C0"
    "26DBDE971A37CD3EF9B8DF644AC385010501EFC6509D7A41";

void require(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

void append(Bytes& to, View from)
{
    to.insert(to.end(), from.begin(), from.end());
}

constexpr std::string_view digits = "0123456789ABCDEF";

[[noreturn]] void unsupported_ca_index(Profile profile, std::uint8_t index)
{
    const auto network = profile == Profile::mastercard_cda ? "Mastercard" : "Visa";
    auto message = std::string("Unsupported ") + network + " CA key index 0x"
        + digits[index >> 4] + digits[index & 0x0f];
    // Visa VSDC CA Public Keys, October 2026, Table 3.
    if (profile == Profile::visa_fdda && index == 0x10) {
        message += " (restricted to transit fare gates)";
    }
    throw std::runtime_error(message);
}

Bytes unhex(std::string_view value)
{
    Bytes result(value.size() / 2);
    for (std::size_t pos = 0; pos < result.size(); ++pos) {
        const auto high = digits.find(value[2 * pos]);
        const auto low = digits.find(value[2 * pos + 1]);
        result[pos] = static_cast<std::uint8_t>(high * 16 + low);
    }
    return result;
}

} // namespace

RsaPublicKey demo_authority(Profile profile, View index)
{
    RsaPublicKey key;
    require(index.size() == 1, "Missing EMV card CA key identifier");
    if (profile == Profile::mastercard_cda) {
        if (index.front() == 0x05) {
            key.modulus = unhex(mastercard_05);
        } else if (index.front() == 0x06) {
            key.modulus = unhex(mastercard_06);
        } else {
            unsupported_ca_index(profile, index.front());
        }
    } else if (index.front() == 0x08) {
        key.modulus = unhex(visa_08);
    } else if (index.front() == 0x09) {
        key.modulus = unhex(visa_09);
    } else {
        unsupported_ca_index(profile, index.front());
    }
    key.exponent = {3};
    return key;
}

namespace {

unsigned read_tag(View& bytes)
{
    require(!bytes.empty(), "Missing EMV tag");
    unsigned tag = bytes.front();
    bytes = bytes.subspan(1);
    if ((tag & 31U) == 31U) {
        for (int count = 0; count < 2; ++count) {
            require(!bytes.empty(), "Truncated EMV tag");
            const auto part = bytes.front();
            bytes = bytes.subspan(1);
            tag = (tag << 8U) | part;
            if ((part & 0x80) == 0) {
                return tag;
            }
        }
        throw std::runtime_error("EMV tag is too long");
    }
    return tag;
}

std::size_t read_length(View& bytes)
{
    require(!bytes.empty(), "Missing EMV length");
    std::size_t size = bytes.front();
    bytes = bytes.subspan(1);
    if (size >= 128) {
        const auto count = size & 127U;
        require(count >= 1, "Indefinite EMV length");
        require(count <= 2, "EMV length is too large");
        require(count <= bytes.size(), "Truncated EMV length");
        size = 0;
        for (const auto part : bytes.first(count)) {
            size = size * 256 + part;
        }
        bytes = bytes.subspan(count);
    }
    return size;
}

struct Tlv {
    unsigned tag;
    bool constructed;
    View value;
    View encoded;
};

bool has_tlv(View& input)
{
    while (!input.empty() && input.front() == 0) {
        input = input.subspan(1);
    }
    return !input.empty();
}

Tlv read_tlv(View& input)
{
    const auto full = input;
    const auto is_constructed = (input.front() & 32U) != 0;
    const auto tag = read_tag(input);
    const auto size = read_length(input);
    require(size <= input.size(), "Truncated EMV data");
    const auto value = input.first(size);
    input = input.subspan(size);
    return {tag, is_constructed, value, full.first(full.size() - input.size())};
}

Tlv read_template(View input, std::string_view extra_data_error)
{
    require(has_tlv(input), "Missing EMV data");
    const auto outer = read_tlv(input);
    require(!has_tlv(input), extra_data_error);
    return outer;
}

template<typename Visit>
void read_fields(View input, const Visit& visit, int depth = 0)
{
    require(depth <= 8, "EMV data is nested too deeply");
    while (has_tlv(input)) {
        const auto field = read_tlv(input);
        if (field.constructed) {
            read_fields(field.value, visit, depth + 1);
        } else {
            visit(field.tag, field.value);
        }
    }
}

void read_fields(View input, Fields& target)
{
    read_fields(input, [&target](unsigned tag, View value) {
        target.insert_or_assign(tag, Bytes(value.begin(), value.end()));
    });
}

const Bytes& field(const Fields& fields, unsigned tag)
{
    static const Bytes missing;
    const auto found = fields.find(tag);
    return found == fields.end() ? missing : found->second;
}

Bytes exchange_apdu(const Exchange& exchange, View command, std::string_view name)
{
    auto response = exchange(command);
    Bytes combined;
    for (int chunk = 0; chunk < 4; ++chunk) {
        require(response.size() >= 2, "Truncated APDU response");
        const auto sw1 = response[response.size() - 2];
        const auto sw2 = response[response.size() - 1];
        append(combined, View(response).first(response.size() - 2));
        if (sw1 == 0x90 && sw2 == 0x00) {
            return combined;
        }
        require(sw1 == 0x61, std::string(name) + " failed");
        const std::array<std::uint8_t, 5> get_response{0x00, 0xc0, 0x00, 0x00, sw2};
        response = exchange(get_response);
    }
    throw std::runtime_error("Too many EMV GET RESPONSE chunks");
}

Bytes send_data(const Exchange& exchange, std::array<std::uint8_t, 4> instruction,
                View data, std::string_view name)
{
    require(data.size() <= 255, "EMV command data is too large");
    Bytes command(instruction.begin(), instruction.end());
    command.push_back(static_cast<std::uint8_t>(data.size()));
    append(command, data);
    command.push_back(0);
    return exchange_apdu(exchange, command, name);
}

Bytes select_application(const Exchange& exchange, View name)
{
    return send_data(exchange, {0, 0xa4, 4, 0}, name, "EMV SELECT");
}

bool matches_rid(View aid, View rid)
{
    return aid.size() >= rid.size() && std::ranges::equal(aid.first(rid.size()), rid);
}

std::pair<Bytes, Profile> find_application(const Exchange& exchange)
{
    const auto directory = select_application(exchange, ppse);
    Bytes aid;
    Profile profile = Profile::mastercard_cda;
    read_fields(directory, [&aid, &profile](unsigned tag, View value) {
        if (tag != 0x4f || !aid.empty()) {
            return;
        }
        if (matches_rid(value, mastercard_rid)) {
            aid.assign(value.begin(), value.end());
        } else if (matches_rid(value, visa_rid)) {
            aid.assign(value.begin(), value.end());
            profile = Profile::visa_fdda;
        }
    });
    require(!aid.empty(), "No supported EMV application in the card directory");
    return {std::move(aid), profile};
}

std::uint8_t bcd(unsigned number)
{
    return static_cast<std::uint8_t>((number / 10) * 16 + number % 10);
}

Bytes transaction_date()
{
    using namespace std::chrono;
    const year_month_day today{floor<days>(system_clock::now())};
    const auto year_value = static_cast<unsigned>(static_cast<int>(today.year()) % 100);
    return {bcd(year_value), bcd(static_cast<unsigned>(today.month())),
            bcd(static_cast<unsigned>(today.day()))};
}

struct Dol {
    Bytes data;
    bool contains_challenge = false;
};

Dol make_dol(View description, const Fields& terminal, std::size_t max_size)
{
    Dol result;
    while (!description.empty()) {
        const auto tag = read_tag(description);
        require(!description.empty(), "Missing EMV data object size");
        const auto length = description.front();
        description = description.subspan(1);
        require(result.data.size() + length <= max_size, "EMV data object list is too large");
        const auto& value = field(terminal, tag);
        if (value.empty()) {
            result.data.insert(result.data.end(), length, 0);
        } else {
            require(value.size() == length, "Unsupported EMV data object size");
            append(result.data, value);
        }
        if (tag == 0x9f37) {
            require(!result.contains_challenge, "Repeated EMV challenge field");
            result.contains_challenge = true;
        }
    }
    return result;
}

struct Session {
    Profile profile;
    Fields fields;
    Bytes aip;
    Bytes static_data;
    Bytes pdol;
    Fields terminal;
};

Bytes read_records(const Exchange& exchange, View afl, Fields& fields)
{
    require(afl.size() % 4 == 0, "Invalid EMV record locator");
    Bytes static_data;
    std::size_t count = 0;
    while (!afl.empty()) {
        const auto sfi_byte = afl[0];
        const auto sfi = sfi_byte >> 3;
        const auto first = afl[1];
        const auto last = afl[2];
        const auto signed_count = afl[3];
        require((sfi_byte & 7) == 0, "Invalid EMV record file number");
        require(sfi >= 1, "Invalid EMV record file number");
        require(sfi <= 30, "Invalid EMV record file number");
        require(first >= 1, "Invalid first EMV record");
        require(first <= last, "Invalid EMV record range");
        require(signed_count <= last - first + 1, "Invalid signed EMV record count");
        for (int number = first; number <= last; ++number) {
            require(++count <= 64, "Too many EMV records in the demo");
            const std::array<std::uint8_t, 5> command{
                0, 0xb2, static_cast<std::uint8_t>(number), static_cast<std::uint8_t>(sfi_byte | 4), 0};
            const auto record = exchange_apdu(exchange, command, "EMV READ RECORD");
            const auto outer = read_template(record, "Extra data after the EMV record");
            require(outer.tag == 0x70, "Invalid EMV record template");
            read_fields(outer.value, fields);
            if (number < first + signed_count) {
                // Book 3 §10.3 includes all record bytes, omitting only the 70 tag and
                // length for SFI 1–10. Padding around and inside the record is signed.
                if (sfi <= 10) {
                    append(static_data, {record.data(), outer.encoded.data()});
                    append(static_data, {outer.value.data(), record.data() + record.size()});
                } else {
                    append(static_data, record);
                }
            }
        }
        afl = afl.subspan(4);
    }
    return static_data;
}

Session start(const Exchange& exchange, const Challenge& challenge, const ProfileCheck& check_profile = {})
{
    const auto [aid, profile] = find_application(exchange);
    if (check_profile) {
        check_profile(profile);
    }
    const auto application = select_application(exchange, aid);
    Fields fci;
    read_fields(View(application), fci);
    Fields terminal;
    terminal.emplace(0x9f66, Bytes{0x21, 0, 0, 0});
    terminal.emplace(0x9f1a, Bytes{0x06, 0x16});
    terminal.emplace(0x9f02, Bytes(detail::demo_amount.begin(), detail::demo_amount.end()));
    terminal.emplace(0x5f2a, Bytes(detail::demo_currency.begin(), detail::demo_currency.end()));
    terminal.emplace(0x9a, transaction_date());
    terminal.emplace(0x9c, Bytes{detail::demo_transaction_type});
    terminal.emplace(0x9f37, Bytes(challenge.begin(), challenge.end()));
    // At maximum length the 83 tag and its two length bytes occupy three bytes of Lc.
    auto pdol = make_dol(field(fci, 0x9f38), terminal, 252);
    if (profile == Profile::visa_fdda) {
        require(pdol.contains_challenge, "Visa did not request the reader challenge");
    }
    Bytes body{0x83};
    if (pdol.data.size() >= 128) {
        body.push_back(0x81);
    }
    body.push_back(static_cast<std::uint8_t>(pdol.data.size()));
    append(body, pdol.data);
    const auto gpo = send_data(exchange, {0x80, 0xa8, 0, 0}, body, "EMV GPO");
    Fields fields;
    const auto outer = read_template(gpo, "Extra data after the EMV GPO response");
    Bytes aip, afl;
    if (outer.tag == 0x80) {
        require(outer.value.size() >= 2, "Truncated EMV application profile");
        aip.assign(outer.value.begin(), outer.value.begin() + 2);
        afl.assign(outer.value.begin() + 2, outer.value.end());
    } else {
        require(outer.tag == 0x77, "Invalid EMV GPO template");
        read_fields(outer.value, fields);
        aip = field(fields, 0x82);
        afl = field(fields, 0x94);
    }
    require(aip.size() == 2, "Missing EMV application profile");
    if (profile == Profile::mastercard_cda) {
        require((aip[0] & 1) != 0, "Mastercard does not declare CDA");
        // The reader does not perform RRP, including when the card advertises it.
        // Book C-2 S3.65 records that outcome in byte 5 of the TVR for CDOL1.
        terminal.emplace(0x95, Bytes{0, 0, 0, 0, 1});
    } else {
        require((aip[0] & 0x20) != 0, "Visa does not declare dynamic authentication");
    }
    auto static_data = read_records(exchange, afl, fields);
    return {profile, std::move(fields), std::move(aip), std::move(static_data), std::move(pdol.data),
            std::move(terminal)};
}

Bytes account_number(const Fields& fields)
{
    if (const auto& account = field(fields, 0x5a); !account.empty()) {
        return account;
    }
    Bytes account;
    for (const auto byte : field(fields, 0x57)) {
        if (byte >> 4 == 0x0d) {
            break;
        }
        if ((byte & 15) == 0x0d) {
            account.push_back(static_cast<std::uint8_t>(byte | 15));
            break;
        }
        account.push_back(byte);
    }
    return account;
}

RsaPublicKey card_key(const Session& session, const AuthorityLookup& lookup)
{
    const auto& fields = session.fields;
    const auto& tags = field(fields, 0x9f4a);
    auto static_data = session.static_data;
    if (!tags.empty()) {
        require(tags == Bytes{0x82}, "Unsupported EMV static authentication fields");
        append(static_data, session.aip);
    }
    const CertificateChain chain{
        {field(fields, 0x90), field(fields, 0x92), field(fields, 0x9f32)},
        {field(fields, 0x9f46), field(fields, 0x9f48), field(fields, 0x9f47)},
        account_number(fields), std::move(static_data)};
    return recover_card_key(lookup(session.profile, field(fields, 0x8f)), chain);
}

std::uint8_t require_arqc(const Fields& fields, Profile profile)
{
    std::uint8_t cid;
    if (profile == Profile::visa_fdda && !fields.contains(0x9f27)) {
        const auto& iad = field(fields, 0x9f10);
        require(iad.size() >= 5 && iad.size() <= 32, "Invalid Visa issuer application data for missing CID");
        // Book C-3 §5.4.3.1 maps IAD byte 5 bits 6–5 into CID bits 8–7.
        cid = static_cast<std::uint8_t>((iad[4] & 0x30U) << 2U);
    } else {
        const auto& given = field(fields, 0x9f27);
        require(given.size() == 1, "Missing EMV cryptogram type");
        cid = given.front();
    }
    require((cid & 0xc0) == 0x80, "The EMV demo expects an ARQC response");
    return cid;
}

struct MastercardResult {
    Proof proof;
    Bytes transaction;
    std::uint8_t cid;
};

MastercardResult collect_mastercard(const Exchange& exchange, const Session& session)
{
    auto terminal = session.terminal;
    terminal[0x9f35] = {0x22};
    terminal[0x9f34] = {0x3f, 0, 0};
    const auto cdol = make_dol(field(session.fields, 0x8c), terminal, 255);
    require(cdol.contains_challenge, "Mastercard did not request the reader challenge");
    const auto answer = send_data(exchange, {0x80, 0xae, 0x90, 0}, cdol.data, "EMV GENERATE AC");
    const auto outer = read_template(answer, "Extra data after the Mastercard response");
    require(outer.tag == 0x77, "Mastercard returned no CDA signature");

    Bytes transaction = session.pdol;
    append(transaction, cdol.data);
    Bytes signature;
    Fields fields;
    auto values = outer.value;
    while (has_tlv(values)) {
        const auto item = read_tlv(values);
        if (item.tag == 0x9f4b) {
            require(signature.empty(), "Duplicate CDA signature");
            signature.assign(item.value.begin(), item.value.end());
        } else {
            append(transaction, item.encoded);
            fields.insert_or_assign(item.tag, Bytes(item.value.begin(), item.value.end()));
        }
    }
    require(!signature.empty(), "Mastercard returned no CDA signature");
    const auto cid = require_arqc(fields, session.profile);
    require(field(fields, 0x9f36).size() == 2, "Missing CDA transaction counter");
    return {Proof{Profile::mastercard_cda, std::move(signature), {}}, std::move(transaction), cid};
}

Proof collect_visa(const Session& session)
{
    require_arqc(session.fields, session.profile);
    const auto& signature = field(session.fields, 0x9f4b);
    const auto& card_data = field(session.fields, 0x9f69);
    require(!signature.empty(), "Visa returned no fDDA signature");
    require(!card_data.empty(), "Visa returned no fDDA card authentication data");
    return {Profile::visa_fdda, signature, card_data};
}

} // namespace

ExtractedKey extract_key(const Exchange& exchange, const Challenge& challenge,
                         const AuthorityLookup& lookup)
{
    const auto session = start(exchange, challenge);
    return {session.profile, card_key(session, lookup)};
}

RsaPublicKey extract_public_key(const Exchange& exchange, const Challenge& challenge,
                              const AuthorityLookup& lookup)
{
    return extract_key(exchange, challenge, lookup).public_key;
}

Proof request_proof(const Exchange& exchange, const Challenge& challenge,
                    const AuthorityLookup& lookup)
{
    const auto session = start(exchange, challenge);
    const auto key = card_key(session, lookup);
    if (session.profile == Profile::mastercard_cda) {
        const auto result = collect_mastercard(exchange, session);
        verify_cda(key, challenge, result.proof, result.transaction, result.cid);
        return result.proof;
    }
    const auto proof = collect_visa(session);
    verify_challenge(key, challenge, proof);
    return proof;
}

Proof collect_proof(const Exchange& exchange, const Challenge& challenge, const ProfileCheck& check_profile)
{
    const auto session = start(exchange, challenge, check_profile);
    if (session.profile == Profile::mastercard_cda) {
        return collect_mastercard(exchange, session).proof;
    }
    return collect_visa(session);
}

} // namespace pyloros::emv
