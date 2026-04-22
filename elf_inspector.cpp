#include <iostream>
#include <fstream>
#include <elf.h>
#include <vector>

void inspect_elf(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        std::cerr << "Error: Cannot open file " << filename << std::endl;
        return;
    }

    
    Elf64_Ehdr header;
    file.read((char*)&header, sizeof(header));

    
    if (header.e_ident[EI_MAG0] != ELFMAG0 || header.e_ident[EI_MAG1] != ELFMAG1) {
        std::cerr << "Error: Not a valid ELF file!" << std::endl;
        return;
    }

    std::cout << "--- ELF Header Information ---" << std::endl;
    std::cout << "Entry point address: 0x" << std::hex << header.e_entry << std::endl;
    std::cout << "Number of section headers: " << std::dec << header.e_shnum << std::endl;

    
    file.seekg(header.e_shoff);
    std::vector<Elf64_Shdr> sections(header.e_shnum);
    file.read((char*)sections.data(), header.e_shnum * sizeof(Elf64_Shdr));

   
    Elf64_Shdr shstrtab = sections[header.e_shstrndx];
    char* names = new char[shstrtab.sh_size];
    file.seekg(shstrtab.sh_offset);
    file.read(names, shstrtab.sh_size);

    std::cout << "\n--- Sections Found ---" << std::endl;
    for (int i = 0; i < header.e_shnum; i++) {
        std::cout << "[" << i << "] " << &names[sections[i].sh_name] 
                  << " \t Type: " << sections[i].sh_type 
                  << " \t Size: " << std::dec << sections[i].sh_size << " bytes" << std::endl;
    }

    delete[] names;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: ./elf_inspector <binary_file>" << std::endl;
        return 1;
    }
    inspect_elf(argv[1]);
    return 0;
}
