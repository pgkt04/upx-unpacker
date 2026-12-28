#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace upx
{
	using bytes = std::vector<std::uint8_t>;
	using view = std::span<const std::uint8_t>;
	inline constexpr std::size_t size_limit = 256u << 20;

	struct image
	{
		bytes data;
		std::uint32_t address;
		std::uint32_t entry;
		std::string sections;
		std::string imports;
	};

	image unpack( view file );
}
