#pragma once

#include <QString>

#include <algorithm>
#include <string>

inline constexpr int activityNoteLimit = 256;

inline bool validActivityNote(const std::string& note)
{
    if (note.size() > 3 * activityNoteLimit) {
        return false;
    }

    const auto decoded = QString::fromUtf8(note.data(), static_cast<qsizetype>(note.size()));
    return decoded.size() <= activityNoteLimit && decoded.toUtf8().toStdString() == note &&
           std::ranges::none_of(decoded, [](QChar character) {
               switch (character.category()) {
               case QChar::Other_Control:
               case QChar::Other_Format:
               case QChar::Separator_Line:
               case QChar::Separator_Paragraph:
                   return true;
               default:
                   return false;
               }
           });
}
