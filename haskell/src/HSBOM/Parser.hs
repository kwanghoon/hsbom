{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Parser
    ( parseAdvisory
    , parseAdvisoryFile
    , parseCabalFile
    , parseCabalContent
    , parseStackFile
    ) where

import qualified Data.Text as T
import qualified Data.Text.IO as TIO
import qualified Data.Text.Encoding as TE
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, catMaybes)
import Data.List (isPrefixOf, isSuffixOf)
import Control.Monad (void)
import Text.Megaparsec
import Text.Megaparsec.Char
import qualified TOML
import System.FilePath ((</>), takeDirectory)
import System.Directory (doesFileExist, doesDirectoryExist, listDirectory)

import HSBOM.Types

-- | Parse advisory from file content
parseAdvisory :: T.Text -> Either String Advisory
parseAdvisory content = do
    -- Normalize line endings (convert \r\n to \n)
    let normalizedContent = normalizeLineEndings content
    
    -- Extract TOML front matter
    let (tomlPart, markdownPart) = extractTomlFrontMatter normalizedContent
    
    -- Parse TOML as a generic value first
    tomlValue <- case TOML.decode tomlPart :: Either TOML.TOMLError TOML.Value of
        Left err -> Left $ "TOML parse error: " ++ show err
        Right val -> Right val
    
    -- Extract fields from TOML using the Value API
    let advisory = parseAdvisoryFromValue tomlValue markdownPart
    
    Right advisory

-- | Normalize line endings to Unix style
normalizeLineEndings :: T.Text -> T.Text
normalizeLineEndings = T.replace "\r\n" "\n" . T.replace "\r" "\n"

-- | Parse advisory from TOML value
parseAdvisoryFromValue :: TOML.Value -> T.Text -> Advisory
parseAdvisoryFromValue tomlValue markdownPart =
    Advisory
        { advId = getTextField ["advisory", "id"] tomlValue "HSEC-0000-0000"
        , advDate = Nothing  -- Would need proper date parsing
        , advCwe = getIntListField ["advisory", "cwe"] tomlValue
        , advCapec = getIntListField ["advisory", "capec"] tomlValue
        , advKeywords = getTextListField ["advisory", "keywords"] tomlValue
        , advAliases = getTextListField ["advisory", "aliases"] tomlValue
        , advRelated = getTextListField ["advisory", "related"] tomlValue
        , advAffected = parseAffectedPackages tomlValue
        , advReferences = parseReferences tomlValue
        , advSummary = extractSummary markdownPart
        , advDetails = markdownPart
        }

-- | Get text field from TOML value by path
getTextField :: [T.Text] -> TOML.Value -> T.Text -> T.Text
getTextField [] _ defaultVal = defaultVal
getTextField path (TOML.Table table) defaultVal = 
    case path of
        [] -> defaultVal
        [key] -> case Map.lookup key table of
            Just (TOML.String s) -> s
            _ -> defaultVal
        (key:rest) -> case Map.lookup key table of
            Just val -> getTextField rest val defaultVal
            Nothing -> defaultVal
getTextField _ _ defaultVal = defaultVal

-- | Get integer list field from TOML value
getIntListField :: [T.Text] -> TOML.Value -> [Int]
getIntListField path (TOML.Table table) = 
    case path of
        [] -> []
        [key] -> case Map.lookup key table of
            Just (TOML.Array arr) -> catMaybes $ map toInt arr
            _ -> []
        (key:rest) -> case Map.lookup key table of
            Just val -> getIntListField rest val
            Nothing -> []
  where
    toInt (TOML.Integer i) = Just (fromIntegral i)
    toInt _ = Nothing
getIntListField _ _ = []

-- | Get text list field from TOML value
getTextListField :: [T.Text] -> TOML.Value -> [T.Text]
getTextListField path (TOML.Table table) = 
    case path of
        [] -> []
        [key] -> case Map.lookup key table of
            Just (TOML.Array arr) -> catMaybes $ map toText arr
            _ -> []
        (key:rest) -> case Map.lookup key table of
            Just val -> getTextListField rest val
            Nothing -> []
  where
    toText (TOML.String s) = Just s
    toText _ = Nothing
getTextListField _ _ = []

-- | Parse affected packages from TOML
parseAffectedPackages :: TOML.Value -> [AffectedPackage]
parseAffectedPackages (TOML.Table table) =
    case Map.lookup "affected" table of
        Just (TOML.Array arr) -> catMaybes $ map parseAffectedPackage arr
        _ -> []
parseAffectedPackages _ = []

-- | Parse single affected package
parseAffectedPackage :: TOML.Value -> Maybe AffectedPackage
parseAffectedPackage (TOML.Table pkgTable) = Just $ AffectedPackage
    { apPackage = case Map.lookup "package" pkgTable of
        Just (TOML.String s) -> Just s
        _ -> Nothing
    , apGhcComponent = case Map.lookup "ghc-component" pkgTable of
        Just (TOML.String s) -> Just s
        _ -> Nothing
    , apCvss = case Map.lookup "cvss" pkgTable of
        Just (TOML.String s) -> s
        _ -> ""
    , apArch = getTextListField ["arch"] (TOML.Table pkgTable)
    , apOs = getTextListField ["os"] (TOML.Table pkgTable)
    , apDeclarations = parseDeclarations pkgTable
    , apVersions = parseVersionRanges pkgTable
    }
parseAffectedPackage _ = Nothing

-- | Parse declarations map
parseDeclarations :: Map.Map T.Text TOML.Value -> Map.Map T.Text T.Text
parseDeclarations pkgTable =
    case Map.lookup "declarations" pkgTable of
        Just (TOML.Table declTable) -> 
            Map.mapMaybe extractString declTable
        _ -> Map.empty
  where
    extractString (TOML.String s) = Just s
    extractString _ = Nothing

-- | Parse version ranges
parseVersionRanges :: Map.Map T.Text TOML.Value -> [VersionRange]
parseVersionRanges pkgTable =
    case Map.lookup "versions" pkgTable of
        Just (TOML.Array arr) -> catMaybes $ map parseVersionRange arr
        _ -> []

-- | Parse single version range
parseVersionRange :: TOML.Value -> Maybe VersionRange
parseVersionRange (TOML.Table vrTable) = Just $ VersionRange
    { vrIntroduced = case Map.lookup "introduced" vrTable of
        Just (TOML.String s) -> Just s
        _ -> Nothing
    , vrFixed = case Map.lookup "fixed" vrTable of
        Just (TOML.String s) -> Just s
        _ -> Nothing
    }
parseVersionRange _ = Nothing

-- | Parse references from TOML
parseReferences :: TOML.Value -> [Reference]
parseReferences (TOML.Table table) =
    case Map.lookup "references" table of
        Just (TOML.Array arr) -> catMaybes $ map parseReference arr
        _ -> []
parseReferences _ = []

-- | Parse single reference
parseReference :: TOML.Value -> Maybe Reference
parseReference (TOML.Table refTable) = Just $ Reference
    { refType = case Map.lookup "type" refTable of
        Just (TOML.String s) -> s
        _ -> "WEB"
    , refUrl = case Map.lookup "url" refTable of
        Just (TOML.String s) -> s
        _ -> ""
    }
parseReference _ = Nothing

-- | Extract TOML front matter from markdown
extractTomlFrontMatter :: T.Text -> (T.Text, T.Text)
extractTomlFrontMatter content =
    let lines' = T.lines content
        -- Find ```toml with optional whitespace
        inToml = dropWhile (not . isTomlMarker) lines'
        tomlLines = takeWhile (not . T.isPrefixOf "```") (drop 1 inToml)
        afterToml = dropWhile (not . T.isPrefixOf "```") (drop 1 inToml)
        markdown = T.unlines (drop 1 afterToml)
    in (T.unlines tomlLines, markdown)
  where
    isTomlMarker line = "```toml" `T.isPrefixOf` T.stripStart line

-- | Extract summary from markdown (first paragraph after heading)
extractSummary :: T.Text -> T.Text
extractSummary md =
    let lines' = T.lines md
        -- Skip empty lines and find first heading
        afterHeading = dropWhile (\l -> T.null l || not (T.isPrefixOf "#" l)) lines'
        -- Skip the heading line itself
        contentLines = if null afterHeading then lines' else tail afterHeading
        -- Take non-empty lines until next heading or end
        paraLines = takeWhile (\l -> not (T.isPrefixOf "#" l)) contentLines
        nonEmptyLines = filter (not . T.null . T.strip) paraLines
    in T.take 200 $ T.unwords nonEmptyLines

-- | Parse advisory from file
parseAdvisoryFile :: FilePath -> IO (Either String Advisory)
parseAdvisoryFile path = do
    -- Read file content with lenient UTF-8 decoding
    rawBytes <- BS.readFile path
    let content = TE.decodeUtf8With (\_ _ -> Just '?') rawBytes  -- Replace invalid bytes with '?'
    
    -- Check if this is a Windows Git symlink (text file with relative path)
    if isWindowsSymlink content
        then do
            -- Resolve the symlink
            let targetPath = resolveSymlink path content
            exists <- doesFileExist targetPath
            if exists
                then do
                    actualContent <- TIO.readFile targetPath
                    return $ parseAdvisory actualContent
                else return $ Left $ "Symlink target not found: " ++ targetPath
        else return $ parseAdvisory content

-- | Check if content looks like a Windows Git symlink
-- Git on Windows stores symlinks as text files with relative paths
isWindowsSymlink :: T.Text -> Bool
isWindowsSymlink content =
    let trimmed = T.strip content
        len = T.length trimmed
        hasNewlines = T.any (== '\n') trimmed
    in len < 100 && not hasNewlines && 
       ("../" `T.isPrefixOf` trimmed || "..\\" `T.isPrefixOf` trimmed)

-- | Resolve Windows symlink path
resolveSymlink :: FilePath -> T.Text -> FilePath
resolveSymlink basePath content =
    let relativePath = T.unpack $ T.strip content
        -- Convert to proper path separators
        normalizedPath = map (\c -> if c == '/' then '\\' else c) relativePath
        baseDir = takeDirectory basePath
    in baseDir </> normalizedPath

-- | Parse Cabal file for dependencies (auto-detects .cabal file in directory)
parseCabalFile :: FilePath -> IO [Dependency]
parseCabalFile path = do
    isDir <- doesDirectoryExist path
    if isDir
        then do
            -- Find .cabal file in directory
            files <- listDirectory path
            let cabalFiles = filter (\f -> ".cabal" `isSuffixOf` f) files
            case cabalFiles of
                [] -> do
                    putStrLn $ "Warning: No .cabal file found in " ++ path
                    return []
                (cabalFile:_) -> do
                    let fullPath = path </> cabalFile
                    content <- TIO.readFile fullPath
                    return $ parseCabalContent content
        else do
            -- Direct file path
            content <- TIO.readFile path
            return $ parseCabalContent content

-- | Parse Cabal file content
parseCabalContent :: T.Text -> [Dependency]
parseCabalContent content =
    let lines' = T.lines content
        depLines = extractBuildDepends lines'
    in concatMap parseDependencyLine depLines

-- | Extract build-depends sections
extractBuildDepends :: [T.Text] -> [T.Text]
extractBuildDepends [] = []
extractBuildDepends (line:rest)
    | "build-depends:" `T.isPrefixOf` T.stripStart line =
        let (deps, remaining) = span isDepLine rest
            depStart = T.drop (T.length "build-depends:") line
        in (depStart : deps) ++ extractBuildDepends remaining
    | otherwise = extractBuildDepends rest
  where
    isDepLine l = T.null (T.stripStart l) || 
                  T.isPrefixOf " " l || 
                  T.isPrefixOf "," l

-- | Parse dependency line
parseDependencyLine :: T.Text -> [Dependency]
parseDependencyLine line =
    let deps = T.splitOn "," line
        parsed = map parseSingleDep deps
    in catMaybes parsed

-- | Parse single dependency specification
parseSingleDep :: T.Text -> Maybe Dependency
parseSingleDep spec =
    let trimmed = T.strip spec
        parts = T.words trimmed
    in case parts of
        [] -> Nothing
        (name:constraint) -> 
            if name `elem` ["base", "ghc-prim", "integer-gmp", "template-haskell"]
            then Nothing
            else Just $ Dependency
                { depName = name
                , depVersion = Nothing
                , depVersionConstraint = if null constraint 
                                        then Nothing 
                                        else Just (T.unwords constraint)
                }

-- | Parse Stack YAML file
parseStackFile :: FilePath -> IO [Dependency]
parseStackFile path = do
    -- Simplified: would need proper YAML parser
    -- For now, just parse Cabal files in the same directory
    parseCabalFile (takeWhile (/= '/') path ++ ".cabal")
