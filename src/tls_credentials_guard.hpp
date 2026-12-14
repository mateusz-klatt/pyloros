#pragma once

#include "pyloros/remote_reader.hpp"

namespace pyloros::detail {

class TlsCredentialsGuard {
public:
    explicit TlsCredentialsGuard(remote_reader::TlsCredentials& credentials) noexcept
        : credentials_(credentials)
    {
    }

    TlsCredentialsGuard(const TlsCredentialsGuard&) = delete;
    TlsCredentialsGuard& operator=(const TlsCredentialsGuard&) = delete;

    ~TlsCredentialsGuard() noexcept
    {
        remote_reader::cleanse_credentials(credentials_);
    }

private:
    remote_reader::TlsCredentials& credentials_;
};

} // namespace pyloros::detail
