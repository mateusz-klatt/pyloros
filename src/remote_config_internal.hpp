#pragma once

#include "pyloros/remote_config.hpp"

#ifndef _WIN32
#include <sys/stat.h>

namespace pyloros::remote_config::detail {

void validate_posix_file(const struct stat& status, KeyFilePolicy policy, uid_t effective_uid);

} // namespace pyloros::remote_config::detail
#endif
