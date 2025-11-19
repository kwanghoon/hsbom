{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Downloader
    ( downloadHackagePackage
    , downloadStackagePackage
    , PackageInfo(..)
    ) where

import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import qualified Data.ByteString.Lazy as BL
import Data.List (isSuffixOf)
import Data.Maybe (listToMaybe)
import Network.HTTP.Simple
import System.IO.Temp
import Codec.Archive.Tar as Tar
import Codec.Compression.GZip as GZip

import HSBOM.Parser (parseCabalContent)
import HSBOM.Types

data PackageInfo = PackageInfo
    { pkgName :: T.Text
    , pkgVersion :: Maybe T.Text
    , pkgDependencies :: [Dependency]
    } deriving (Show, Eq)

-- | Download and parse a package from Hackage
downloadHackagePackage :: T.Text -> Maybe T.Text -> IO (Either String PackageInfo)
downloadHackagePackage packageName maybeVersion = do
    -- Determine version to download
    version <- case maybeVersion of
        Just v -> return v
        Nothing -> getLatestHackageVersion packageName
    
    let url = hackagePackageUrl packageName version
    putStrLn $ "Downloading " ++ T.unpack packageName ++ "-" ++ T.unpack version ++ " from Hackage..."
    
    -- Download tarball
    response <- httpLBS $ parseRequest_ $ T.unpack url
    let tarballData = getResponseBody response
    
    -- Extract and parse .cabal file
    withSystemTempDirectory "hsbom-download" $ \tmpDir -> do
        let entries = Tar.read $ GZip.decompress tarballData
        cabalContent <- extractCabalFile entries packageName version
        
        case cabalContent of
            Nothing -> return $ Left "Could not find .cabal file in package"
            Just content -> do
                let deps = parseCabalContent content
                return $ Right $ PackageInfo packageName (Just version) deps

-- | Download package from Stackage (redirects to Hackage)
downloadStackagePackage :: T.Text -> T.Text -> IO (Either String PackageInfo)
downloadStackagePackage resolver packageName = do
    -- Query Stackage for version
    version <- getStackageVersion resolver packageName
    downloadHackagePackage packageName (Just version)

-- | Get latest version from Hackage
-- Uses simple parsing from HTML - looks for /package/name-VERSION/ patterns
getLatestHackageVersion :: T.Text -> IO T.Text
getLatestHackageVersion packageName = do
    let url = "https://hackage.haskell.org/package/" ++ T.unpack packageName
    response <- httpBS $ parseRequest_ url
    let body = TE.decodeUtf8 $ getResponseBody response
    
    -- Look for /package/packagename-VERSION/ pattern in HTML
    -- The package page contains links like href="/package/aeson-2.2.3.0/..."
    let linkPattern = "/package/" <> packageName <> "-"
    case T.breakOn linkPattern body of
        (_, rest) | not (T.null rest) -> do
            -- Extract version after the pattern
            let afterPattern = T.drop (T.length linkPattern) rest
            let version = T.takeWhile (\c -> c == '.' || (c >= '0' && c <= '9')) afterPattern
            if T.length version >= 3 && T.any (== '.') version
                then return version
                else error $ "Could not parse version for: " ++ T.unpack packageName
        _ -> error $ "Could not find package link for: " ++ T.unpack packageName

-- | Get version from Stackage resolver
getStackageVersion :: T.Text -> T.Text -> IO T.Text
getStackageVersion resolver packageName = do
    let url = "https://www.stackage.org/" ++ T.unpack resolver ++ "/package/" ++ T.unpack packageName
    response <- httpBS $ parseRequest_ url
    let body = TE.decodeUtf8 $ getResponseBody response
    
    -- Look for pattern like /package/packagename-VERSION in HTML
    -- Stackage pages contain links to Hackage with version numbers
    let linkPattern = "/" <> packageName <> "-"
    case T.breakOn linkPattern body of
        (_, rest) | not (T.null rest) -> do
            let afterPattern = T.drop (T.length linkPattern) rest
            let version = T.takeWhile (\c -> c == '.' || (c >= '0' && c <= '9')) afterPattern
            if T.length version >= 3 && T.any (== '.') version
                then return version
                else error $ "Could not parse version from Stackage for: " ++ T.unpack packageName
        _ -> error $ "Could not find package in Stackage resolver: " ++ T.unpack resolver

-- | Construct Hackage package URL
hackagePackageUrl :: T.Text -> T.Text -> T.Text
hackagePackageUrl name version =
    T.concat ["https://hackage.haskell.org/package/", name, "-", version, "/", name, "-", version, ".tar.gz"]

-- | Extract .cabal file from tar entries
extractCabalFile :: Tar.Entries Tar.FormatError -> T.Text -> T.Text -> IO (Maybe T.Text)
extractCabalFile entries packageName version = do
    let cabalFiles = findCabalFiles entries packageName version
    return $ listToMaybe cabalFiles

-- | Find .cabal files in tar entries
findCabalFiles :: Tar.Entries Tar.FormatError -> T.Text -> T.Text -> [T.Text]
findCabalFiles Tar.Done _ _ = []
findCabalFiles (Tar.Fail _) _ _ = []
findCabalFiles (Tar.Next entry rest) packageName version =
    let path = Tar.entryPath entry
        isCabal = ".cabal" `isSuffixOf` path
        content = case Tar.entryContent entry of
            Tar.NormalFile bs _ -> Just $ TE.decodeUtf8 $ BL.toStrict bs
            _ -> Nothing
    in case content of
        Just c | isCabal -> c : findCabalFiles rest packageName version
        _ -> findCabalFiles rest packageName version
