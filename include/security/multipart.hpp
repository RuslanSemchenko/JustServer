#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace js {

// The parts of a multipart/form-data body that the WAF has to look at: the
// headers of every part (file names included) and the values of ordinary
// fields. The content of uploaded files is left out.
//
// Deliberately strict: a backend must not be able to read as a field what was
// skipped here as a file. Returns nullopt for anything that is not unambiguous,
// and the caller then inspects the whole body.
std::optional<std::string> multipart_inspectable(std::string_view content_type,
                                                 std::string_view body);

} // namespace js
