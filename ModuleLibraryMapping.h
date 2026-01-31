//
// Created by godiwik on 1/27/26.
//

#ifndef CREATE_FSELF_CPP_MODULELIBRARYMAPPING_H
#define CREATE_FSELF_CPP_MODULELIBRARYMAPPING_H
#include <string>

#include "ElfInfo.h"

class ModuleLibraryMapping {
protected:
    std::string m_Name;
    std::string m_Module;
    std::vector<std::shared_ptr<ElfInfo>> m_Libraries;

public:
    ModuleLibraryMapping(const std::string p_Name, const std::string p_Module) :
        m_Name(p_Name),
        m_Module(p_Module)
    {}

    [[nodiscard]] const std::string& GetName() const { return m_Name; }
    [[nodiscard]] const std::string& GetModule() const { return m_Module; }
    std::vector<std::shared_ptr<ElfInfo>>& GetLibraries() { return m_Libraries; }
};
#endif //CREATE_FSELF_CPP_MODULELIBRARYMAPPING_H