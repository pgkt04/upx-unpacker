#include "unpack.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace fs = std::filesystem;

static upx::bytes read_file( const fs::path& path )
{
	if ( !fs::is_regular_file( path ) )
		throw std::runtime_error( "expected a regular file" );

	std::ifstream file( path, std::ios::binary | std::ios::ate );
	const std::streamoff size = file.tellg();
	if ( size <= 0 || size > std::streamoff( upx::size_limit ) )
		throw std::runtime_error( "unreadable or invalid input size (maximum 256 MiB)" );

	upx::bytes data( static_cast<std::size_t>( size ) );
	if ( !file.seekg( 0 ).read( reinterpret_cast<char*>( data.data() ), size ) )
		throw std::runtime_error( "could not read input" );
	return data;
}

static void write_file( const fs::path& path, const auto& data )
{
	std::ofstream file;
	file.exceptions( std::ios::failbit | std::ios::badbit );
	file.open( path, std::ios::binary );
	file.write( reinterpret_cast<const char*>( data.data() ), static_cast<std::streamsize>( data.size() ) );
	file.close();
}

int main( int argc, char** argv )
{
	const bool help = argc == 2 && std::string_view( argv[ 1 ] ) == "--help";
	if ( help || argc != 3 )
	{
		std::cout << "usage: upx-unpacker <input> <new-output-directory>\n";
		return help ? 0 : 2;
	}

	try
	{
		const fs::path out = argv[ 2 ];
		const auto image = upx::unpack( read_file( argv[ 1 ] ) );
		if ( !fs::create_directory( out ) )
			throw std::runtime_error( "output directory already exists" );

		write_file( out / "sections.tsv", image.sections );
		write_file( out / "imports.tsv", image.imports );
		write_file( out / "image.bin", image.data );
		std::cout << "load=0x" << std::hex << image.address << " entry=0x" << image.entry
		          << " bytes=" << std::dec << image.data.size() << '\n';
		return 0;
	}
	catch ( const std::exception& error )
	{
		std::cerr << "upx-unpacker: " << error.what() << '\n';
		return 1;
	}
}
