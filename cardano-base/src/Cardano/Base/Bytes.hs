{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE TypeApplications #-}

module Cardano.Base.Bytes (
  byteArrayFromByteString,
  byteArrayToByteString,
  byteStringToByteArray,
  byteArrayFromShortByteString,
  byteArrayToShortByteString,
  byteArrayFromLazyByteString,
  byteArrayToLazyByteString,
  slice,
  splitsAt,
)
where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as BSL
import qualified Data.ByteString.Short as SBS
import Data.MemPack.Buffer (
  byteArrayFromShortByteString,
  byteArrayToShortByteString,
 )
import Data.Primitive.ByteArray (ByteArray (..))
#if !MIN_VERSION_bytestring(0,13,0)
import qualified Data.ByteString.Lazy.Internal as BSL (ByteString (Chunk, Empty))
import qualified Data.ByteString.Unsafe as BSU
import Data.Int (Int64)
import Data.Primitive.ByteArray (copyPtrToMutableByteArray, newByteArray, unsafeFreezeByteArray)
import Data.Word (Word8)
import Foreign.Ptr (Ptr, castPtr)
import System.IO.Unsafe (unsafeDupablePerformIO)
#endif

-- | /O(n)/ - Convert a `ByteArray` to `ByteString`.
--
-- /Note/ - In case when supplied `ByteArray` was allocated as pinned this function will perform an
-- /O(1)/ cast, instead of doing a full copy.
byteArrayToByteString :: ByteArray -> ByteString
byteArrayToByteString = SBS.fromShort . byteArrayToShortByteString
{-# INLINE byteArrayToByteString #-}

-- | /O(n)/ - Convert a strict `ByteString` to a `ByteArray`.
byteArrayFromByteString :: ByteString -> ByteArray
byteArrayFromByteString = byteArrayFromShortByteString . SBS.toShort
{-# INLINE byteArrayFromByteString #-}

-- | /O(n)/ - Convert a lazy `ByteString` to a `ByteArray`.
--
-- prop> \xs -> let bsl = BSL.pack xs in byteArrayToLazyByteString (byteArrayFromLazyByteString bsl) == bsl
byteArrayFromLazyByteString :: BSL.ByteString -> ByteArray
#if MIN_VERSION_bytestring(0,13,0)
byteArrayFromLazyByteString = byteArrayFromShortByteString . SBS.lazyToShort
#else
byteArrayFromLazyByteString lbs = unsafeDupablePerformIO $ do
  mba <- newByteArray (fromIntegral @Int64 @Int (BSL.length lbs))
  let go !_ BSL.Empty = pure ()
      go !off (BSL.Chunk c cs) = do
        BSU.unsafeUseAsCStringLen c $ \(ptr, len) ->
          copyPtrToMutableByteArray mba off (castPtr ptr :: Ptr Word8) len
        go (off + BS.length c) cs
  go 0 lbs
  unsafeFreezeByteArray mba
#endif

-- | /O(n)/ - Same as `byteArrayToByteString`, but further convert into a lazy `ByteString`.
byteArrayToLazyByteString :: ByteArray -> BSL.ByteString
byteArrayToLazyByteString = BS.fromStrict . byteArrayToByteString
{-# INLINE byteArrayToLazyByteString #-}

byteStringToByteArray :: ByteString -> ByteArray
byteStringToByteArray = byteArrayFromShortByteString . SBS.toShort
{-# INLINE byteStringToByteArray #-}
{-# DEPRECATED byteStringToByteArray "In favor of more consistently named `byteArrayFromByteString`" #-}

slice :: Word -> Word -> ByteString -> ByteString
slice offset size =
  BS.take (fromIntegral @Word @Int size)
    . BS.drop (fromIntegral @Word @Int offset)

splitsAt :: [Int] -> ByteString -> [ByteString]
splitsAt = go 0
  where
    go !_ [] bs
      | BS.null bs = []
      | otherwise = [bs]
    go !off (sz : szs) bs
      | BS.length bs >= sz = BS.take sz bs : go (off + sz) szs (BS.drop sz bs)
      | otherwise = []
