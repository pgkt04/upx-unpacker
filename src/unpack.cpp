#include "unpack.hpp"
#include "format.hpp"
#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace upx
{
	using std::size_t;
	using std::uint32_t;

	static void require( bool ok, const char* reason )
	{
		if ( !ok )
			throw std::runtime_error( reason );
	}

	static view range( view data, size_t offset, size_t size )
	{
		require( offset <= data.size() && size <= data.size() - offset, "truncated or invalid range" );
		return data.subspan( offset, size );
	}

	static uint32_t u16( view data, size_t offset )
	{
		const auto p = range( data, offset, 2 );
		return p[ 0 ] | ( p[ 1 ] << 8 );
	}

	static uint32_t u32( view data, size_t offset )
	{
		const auto p = range( data, offset, 4 );
		return p[ 0 ] | ( p[ 1 ] << 8 ) | ( p[ 2 ] << 16 ) | ( uint32_t( p[ 3 ] ) << 24 );
	}

	static std::string_view label( view data, size_t offset, bool section = false )
	{
		constexpr size_t max_import_name = 512;
		const auto bytes = range( data, offset, section ? pe::section::name_size : 1 );
		const size_t limit = section ? pe::section::name_size : std::min( max_import_name, data.size() - offset );
		size_t n = 0;
		while ( n < limit && data[ offset + n ] )
		{
			const auto c = data[ offset + n++ ];
			require( c >= 32 && c < 127, "invalid name" );
		}
		require( section || ( n && n < limit ), "unterminated import name" );
		return { reinterpret_cast<const char*>( bytes.data() ), n };
	}

	static uint32_t adler32( view data )
	{
		constexpr uint32_t modulus = 65521;
		constexpr size_t max_block_without_overflow = 5552;
		uint32_t a = 1, b = 0;
		while ( !data.empty() )
		{
			const size_t count = std::min( max_block_without_overflow, data.size() );
			for ( auto c : data.first( count ) )
			{
				a += c;
				b += a;
			}
			a %= modulus;
			b %= modulus;
			data = data.subspan( count );
		}
		return ( b << 16 ) | a;
	}

	struct bit_stream
	{
		view data;
		size_t pos = 0;
		uint32_t bits = 0;
		unsigned left = 0;

		unsigned bit()
		{
			if ( !left )
			{
				bits = u32( data, pos );
				pos += sizeof( bits );
				left = sizeof( bits ) * 8;
			}
			return ( bits >> --left ) & 1;
		}

		std::uint8_t byte()
		{
			require( pos < data.size(), "truncated NRV2E stream" );
			return data[ pos++ ];
		}
	};

	static bytes inflate( view stream, size_t size )
	{
		constexpr uint32_t reuse_distance = 2, distance_bias = 3;
		constexpr uint32_t end_marker = UINT32_MAX;
		constexpr uint32_t max_prefix = ( end_marker >> 8 ) + distance_bias;
		constexpr size_t long_distance = 0x500;
		bit_stream in{ stream };
		bytes out;
		out.reserve( size );
		size_t distance = 1;
		for ( ;; )
		{
			while ( in.bit() )
			{
				require( out.size() < size, "literal past end" );
				out.push_back( in.byte() );
			}

			uint32_t prefix = 1;
			for ( ;; )
			{
				prefix = prefix * 2 + in.bit();
				require( prefix <= max_prefix, "invalid distance code" );
				if ( in.bit() )
					break;
				prefix = ( prefix - 1 ) * 2 + in.bit();
			}

			bool short_match;
			if ( prefix == reuse_distance )
				short_match = in.bit() != 0;
			else
			{
				const uint32_t packed = ( ( prefix - distance_bias ) << 8 ) | in.byte();
				if ( packed == end_marker )
				{
					require( in.pos == stream.size() && out.size() == size, "wrong NRV2E extent" );
					return out;
				}
				distance = ( packed >> 1 ) + 1;
				short_match = !( packed & 1 );
			}

			size_t count;
			if ( short_match )
				count = 2 + in.bit();
			else if ( in.bit() )
				count = 4 + in.bit();
			else
			{
				count = 1;
				do
				{
					count = count * 2 + in.bit();
					require( count <= size, "invalid match length" );
				} while ( !in.bit() );
				count += 4;
			}
			count += distance > long_distance;
			require( distance <= out.size() && count <= size - out.size(), "invalid back-reference" );
			while ( count-- )
				out.push_back( out[ out.size() - distance ] );
		}
	}

	struct pe32
	{
		view header, optional, sections;

		pe32( view file, size_t start )
			: header( range( file, start, pe::optional_start + pe::optional_size ) ),
			  optional( header.subspan( pe::optional_start ) )
		{
			require( u32( header, 0 ) == pe::signature && u16( header, pe::machine ) == pe::i386 &&
			         u16( header, pe::optional_size_at ) == pe::optional_size && u16( optional, 0 ) == pe::pe32_magic,
			         "expected an i386 PE32 header" );
			const auto count = u16( header, pe::section_count );
			require( count && count <= pe::max_sections, "invalid section count" );
			sections = range( file, start + header.size(), pe::section::size * count );
		}

		view section( size_t index ) const
		{
			return range( sections, index * pe::section::size, pe::section::size );
		}
	};

	static void unfilter( bytes& data, size_t start, size_t length, unsigned marker )
	{
		constexpr unsigned call = 0xe8, jump = 0xe9;
		constexpr size_t instruction_size = 1 + sizeof( uint32_t ), max_code_size = 0xffffff;
		require( start <= data.size() && length <= data.size() - start && length <= max_code_size, "invalid code range" );
		for ( size_t p = start; p + instruction_size < start + length; ++p )
		{
			if ( ( data[ p ] != call && data[ p ] != jump ) || data[ p + 1 ] != marker )
				continue;
			const uint32_t target = ( data[ p + 2 ] << 16 ) | ( data[ p + 3 ] << 8 ) | data[ p + 4 ];
			const uint32_t relative = target - uint32_t( p + 1 );
			for ( unsigned shift = 0; shift < 32; shift += 8 )
				data[ ++p ] = std::uint8_t( relative >> shift );
		}
	}

	static std::string read_imports( view image, size_t pos, view names, uint32_t origin )
	{
		std::ostringstream rows;
		rows << "iat_rva\tmodule\tsymbol\n";
		constexpr size_t max_imports = 65536, slot_size = sizeof( uint32_t );
		size_t symbols = 0;
		while ( const auto dll = u32( image, pos ) )
		{
			const auto name = label( names, dll );
			size_t slot = u32( image, pos + slot_size );
			pos += 2 * slot_size;
			for ( ;; )
			{
				const auto tag = import_tag( range( image, pos++, 1 ).front() );
				if ( tag == import_tag::end )
					break;
				require( ++symbols <= max_imports && slot < image.size() && image.size() - slot >= slot_size, "invalid import table" );
				rows << "0x" << std::hex << origin + slot << '\t' << name << '\t';
				if ( tag == import_tag::name )
				{
					const auto symbol = label( image, pos );
					rows << symbol;
					pos += symbol.size() + 1;
				}
				else if ( tag == import_tag::ordinal )
				{
					rows << '#' << std::dec << u16( image, pos );
					pos += 2;
				}
				else
				{
					require( tag == import_tag::ordinal_ref, "unsupported import tag" );
					const auto ordinal = u32( names, u32( image, pos ) );
					require( ordinal & pe::ordinal_flag, "invalid import ordinal" );
					rows << '#' << std::dec << ( ordinal & pe::ordinal_mask );
					pos += slot_size;
				}
				rows << '\n';
				slot += slot_size;
			}
		}
		return std::move( rows ).str();
	}

	image unpack( view file )
	{
		require( file.size() <= size_limit && u16( file, 0 ) == pe::mz, "expected MZ input" );
		const pe32 packed( file, u32( file, pe::nt_offset ) );
		const auto upx1 = packed.section( 1 );
		require( label( packed.section( 0 ), 0, true ) == "UPX0" && label( upx1, 0, true ) == "UPX1", "expected UPX0 and UPX1" );
		const size_t start = u32( upx1, pe::section::raw_offset );
		require( start >= pack::size, "invalid UPX1 offset" );
		const auto h = range( file, start - pack::size, pack::size );
		const auto transform = filter( h[ pack::filter_at ] );
		require( u32( h, 0 ) == pack::magic && h[ pack::version_at ] == pack::version && h[ pack::format_at ] == pack::pe32_format &&
		         method( h[ pack::method_at ] ) == method::nrv2e_le32 && !h[ pack::mru ] &&
		         ( transform == filter::none || transform == filter::x86_call_jump ), "unsupported UPX format, method or filter" );
		unsigned sum = 0;
		for ( auto c : h.subspan( pack::version_at, pack::checksum - pack::version_at ) )
			sum += c;
		require( sum % pack::checksum_modulus == h[ pack::checksum ], "UPX header checksum mismatch" );

		const size_t size = u32( h, pack::raw_size ), length = u32( h, pack::packed_size );
		require( length && length <= u32( upx1, pe::section::raw_size ) && length <= size && size <= size_limit, "invalid stream sizes" );
		const auto stream = range( file, start, length );
		require( adler32( stream ) == u32( h, pack::packed_sum ), "compressed checksum mismatch" );
		auto data = inflate( stream, size );
		require( adler32( data ) == u32( h, pack::raw_sum ), "decompressed checksum mismatch" );

		const size_t saved = u32( data, size - sizeof( uint32_t ) );
		const pe32 original( data, saved );
		const auto opt = original.optional;
		const auto origin = u32( original.section( 0 ), pe::section::rva );
		const auto base = u32( opt, pe::opt::image_base ), entry = u32( opt, pe::opt::entry_rva );
		require( origin <= UINT32_MAX - base && saved <= UINT32_MAX - base - origin &&
		         ( !entry || ( entry >= origin && entry - origin < saved ) ), "invalid virtual address" );
		std::ostringstream sections;
		sections << "section\trva\tvirtual_size\traw_size\n";
		for ( size_t i = 0; i < original.sections.size() / pe::section::size; ++i )
		{
			const auto section = original.section( i );
			sections << label( section, 0, true ) << "\t0x" << std::hex << u32( section, pe::section::rva ) << std::dec
			         << '\t' << u32( section, pe::section::virtual_size ) << '\t' << u32( section, pe::section::raw_size ) << '\n';
		}

		std::string imports = "iat_rva\tmodule\tsymbol\n";
		size_t end = saved;
		if ( u32( opt, pe::opt::import_rva ) && u32( opt, pe::opt::import_size ) > pe::import_descriptor_size )
		{
			const auto extra = saved + original.header.size() + original.sections.size();
			end = u32( data, extra );
			require( end < saved, "invalid import offset" );
			const auto resources = packed.section( 2 );
			const auto rsrc = range( file, u32( resources, pe::section::raw_offset ), u32( resources, pe::section::raw_size ) );
			const size_t offset = u32( packed.optional, pe::opt::import_rva ) - u32( resources, pe::section::rva );
			require( offset < rsrc.size(), "invalid packed imports" );
			imports = read_imports( view( data ).first( saved ), end, rsrc.subspan( offset ), origin );
		}
		require( end && ( !entry || entry - origin < end ), "entry outside image" );
		const auto code_start = u32( opt, pe::opt::code_rva ) - origin, code_size = u32( opt, pe::opt::code_size );
		data.resize( end );
		if ( transform == filter::x86_call_jump )
			unfilter( data, code_start, code_size, h[ pack::marker ] );
		return { std::move( data ), base + origin, entry ? base + entry : 0, std::move( sections ).str(), std::move( imports ) };
	}
}
