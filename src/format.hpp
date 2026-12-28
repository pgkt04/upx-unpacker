#pragma once
#include <cstddef>
#include <cstdint>

namespace upx
{
	enum class method : std::uint8_t { nrv2e_le32 = 8 };
	enum class filter : std::uint8_t { none = 0, x86_call_jump = 0x26 };
	enum class import_tag : std::uint8_t { end = 0, name = 1, ordinal_ref = 0xfe, ordinal = 0xff };

	namespace pack
	{
		inline constexpr std::uint32_t magic = 0x21585055;
		inline constexpr std::uint8_t version = 13, pe32_format = 9;
		inline constexpr unsigned checksum_modulus = 251;
		inline constexpr std::size_t size = 32;
		inline constexpr std::size_t version_at = 4, format_at = 5, method_at = 6;
		inline constexpr std::size_t raw_sum = 8, packed_sum = 12, raw_size = 16, packed_size = 20;
		inline constexpr std::size_t filter_at = 28, marker = 29, mru = 30, checksum = 31;
	}

	namespace pe
	{
		inline constexpr std::uint16_t mz = 0x5a4d, i386 = 0x14c, pe32_magic = 0x10b;
		inline constexpr std::uint32_t signature = 0x4550, ordinal_flag = 0x80000000, ordinal_mask = 0xffff;
		inline constexpr std::size_t nt_offset = 0x3c, file_header_size = 20, optional_size = 224;
		inline constexpr std::size_t optional_start = sizeof( signature ) + file_header_size;
		inline constexpr std::size_t machine = 4, section_count = 6, optional_size_at = 20;
		inline constexpr std::size_t max_sections = 96, import_descriptor_size = 20;

		namespace opt
		{
			inline constexpr std::size_t code_size = 4, entry_rva = 16, code_rva = 20, image_base = 28;
			inline constexpr std::size_t import_rva = 104, import_size = 108;
		}

		namespace section
		{
			inline constexpr std::size_t size = 40, name_size = 8, virtual_size = 8, rva = 12;
			inline constexpr std::size_t raw_size = 16, raw_offset = 20;
		}
	}
}
