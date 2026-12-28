#include "unpack.hpp"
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
		const auto bytes = range( data, offset, section ? 8 : 1 );
		const size_t limit = section ? 8 : std::min<size_t>( 512, data.size() - offset );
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
		uint32_t a = 1, b = 0;
		while ( !data.empty() )
		{
			const size_t count = std::min<size_t>( 5552, data.size() );
			for ( auto c : data.first( count ) )
			{
				a += c;
				b += a;
			}
			a %= 65521;
			b %= 65521;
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
				pos += 4;
				left = 32;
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
				require( prefix <= 0x1000002, "invalid distance code" );
				if ( in.bit() )
					break;
				prefix = ( prefix - 1 ) * 2 + in.bit();
			}

			bool short_match;
			if ( prefix == 2 )
				short_match = in.bit() != 0;
			else
			{
				const uint32_t packed = ( ( prefix - 3 ) << 8 ) | in.byte();
				if ( packed == 0xffffffff )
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
			count += distance > 0x500;
			require( distance <= out.size() && count <= size - out.size(), "invalid back-reference" );
			while ( count-- )
				out.push_back( out[ out.size() - distance ] );
		}
	}

	struct pe32
	{
		view header, sections;

		pe32( view file, size_t start ) : header( range( file, start, 248 ) )
		{
			require( u32( header, 0 ) == 0x4550 && u16( header, 4 ) == 0x14c &&
			         u16( header, 20 ) == 224 && u16( header, 24 ) == 0x10b, "expected an i386 PE32 header" );
			const auto count = u16( header, 6 );
			require( count && count <= 96, "invalid section count" );
			sections = range( file, start + header.size(), 40 * count );
		}
	};

	static void unfilter( bytes& data, size_t start, size_t length, unsigned marker )
	{
		require( start <= data.size() && length <= data.size() - start && length <= 0xffffff, "invalid code range" );
		for ( size_t p = start; p + 5 < start + length; ++p )
		{
			if ( ( data[ p ] & 0xfe ) != 0xe8 || data[ p + 1 ] != marker )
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
		size_t symbols = 0;
		while ( const auto dll = u32( image, pos ) )
		{
			const auto name = label( names, dll );
			size_t slot = u32( image, pos + 4 );
			pos += 8;
			while ( const auto tag = range( image, pos++, 1 ).front() )
			{
				require( ++symbols <= 65536 && slot < image.size() && image.size() - slot >= 4, "invalid import table" );
				rows << "0x" << std::hex << origin + slot << '\t' << name << '\t';
				if ( tag == 1 )
				{
					const auto symbol = label( image, pos );
					rows << symbol;
					pos += symbol.size() + 1;
				}
				else if ( tag == 0xff )
				{
					rows << '#' << std::dec << u16( image, pos );
					pos += 2;
				}
				else
				{
					const auto ordinal = u32( names, u32( image, pos ) );
					require( ordinal & 0x80000000, "invalid import ordinal" );
					rows << '#' << std::dec << ( ordinal & 0xffff );
					pos += 4;
				}
				rows << '\n';
				slot += 4;
			}
		}
		return std::move( rows ).str();
	}

	image unpack( view file )
	{
		require( file.size() <= size_limit && u16( file, 0 ) == 0x5a4d, "expected MZ input" );
		const pe32 packed( file, u32( file, 60 ) );
		const auto s = packed.sections;
		require( label( s, 0, true ) == "UPX0" && label( s, 40, true ) == "UPX1", "expected UPX0 and UPX1" );
		const size_t start = u32( s, 60 );
		require( start >= 32, "invalid UPX1 offset" );
		const auto h = range( file, start - 32, 32 );
		require( u32( h, 0 ) == 0x21585055 && h[ 4 ] == 13 && h[ 5 ] == 9 && h[ 6 ] == 8 &&
		         ( h[ 28 ] == 0 || h[ 28 ] == 0x26 ) && !h[ 30 ], "unsupported UPX format, method or filter" );
		unsigned sum = 0;
		for ( auto c : h.subspan( 4, 27 ) )
			sum += c;
		require( sum % 251 == h[ 31 ], "UPX header checksum mismatch" );

		const size_t size = u32( h, 16 ), length = u32( h, 20 );
		require( length && length <= u32( s, 56 ) && length <= size && size <= size_limit, "invalid stream sizes" );
		const auto stream = range( file, start, length );
		require( adler32( stream ) == u32( h, 12 ), "compressed checksum mismatch" );
		auto data = inflate( stream, size );
		require( adler32( data ) == u32( h, 8 ), "decompressed checksum mismatch" );

		const size_t saved = u32( data, size - 4 );
		const pe32 original( data, saved );
		const auto opt = original.header.subspan( 24 );
		const auto origin = u32( original.sections, 12 );
		const auto base = u32( opt, 28 ), entry = u32( opt, 16 );
		require( origin <= 0xffffffffu - base && saved <= 0xffffffffu - base - origin &&
		         ( !entry || ( entry >= origin && entry - origin < saved ) ), "invalid virtual address" );
		std::ostringstream sections;
		sections << "section\trva\tvirtual_size\traw_size\n";
		for ( size_t i = 0; i < original.sections.size(); i += 40 )
		{
			const auto section = original.sections.subspan( i, 40 );
			sections << label( section, 0, true ) << "\t0x" << std::hex << u32( section, 12 ) << std::dec
			         << '\t' << u32( section, 8 ) << '\t' << u32( section, 16 ) << '\n';
		}

		std::string imports = "iat_rva\tmodule\tsymbol\n";
		size_t end = saved;
		if ( u32( opt, 104 ) && u32( opt, 108 ) > 20 )
		{
			const auto extra = saved + original.header.size() + original.sections.size();
			end = u32( data, extra );
			require( end < saved, "invalid import offset" );
			const auto rsrc = range( file, u32( s, 100 ), u32( s, 96 ) );
			const size_t offset = u32( packed.header, 128 ) - u32( s, 92 );
			require( offset < rsrc.size(), "invalid packed imports" );
			imports = read_imports( view( data ).first( saved ), end, rsrc.subspan( offset ), origin );
		}
		require( end && ( !entry || entry - origin < end ), "entry outside image" );
		const auto code_start = u32( opt, 20 ) - origin, code_size = u32( opt, 4 );
		data.resize( end );
		if ( h[ 28 ] == 0x26 )
			unfilter( data, code_start, code_size, h[ 29 ] );
		return { std::move( data ), base + origin, entry ? base + entry : 0, std::move( sections ).str(), std::move( imports ) };
	}
}
