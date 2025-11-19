{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Report
    ( generateReport
    , formatTextReport
    , formatJSONReport
    ) where

import qualified Data.Text as T
import qualified Data.Text.IO as TIO
import qualified Data.Text.Encoding as TE
import qualified Data.Map.Strict as Map
import qualified Data.Aeson as A
import qualified Data.Aeson.Encode.Pretty as AP
import qualified Data.ByteString.Lazy as BL
import Data.List (groupBy, sortBy)
import Data.Function (on)

import HSBOM.Types

-- | Generate report in specified format
generateReport :: String -> [VulnerabilityMatch] -> T.Text
generateReport "json" = formatJSONReport
generateReport _ = formatTextReport

-- | Format matches as text report
formatTextReport :: [VulnerabilityMatch] -> T.Text
formatTextReport [] = "✓ No vulnerabilities found!\n"
formatTextReport matches =
    let header = T.replicate 70 "=" <> "\n" <>
                "VULNERABILITY REPORT - Found " <> T.pack (show $ length matches) <> " issue(s)\n" <>
                T.replicate 70 "=" <> "\n\n"
        
        -- Group by package
        grouped = groupBy ((==) `on` (depName . vmDependency)) $
                 sortBy (compare `on` (depName . vmDependency)) matches
        
        body = T.concat $ map formatPackageGroup grouped
        
        footer = T.replicate 70 "=" <> "\n"
    in header <> body <> footer

-- | Format vulnerability group for a package
formatPackageGroup :: [VulnerabilityMatch] -> T.Text
formatPackageGroup [] = ""
formatPackageGroup matches@(firstMatch:_) =
    let pkgName = depName $ vmDependency firstMatch
        pkgHeader = "Package: " <> pkgName <> "\n"
        vulnDetails = T.concat $ map formatVulnerability matches
    in pkgHeader <> vulnDetails <> "\n"

-- | Format single vulnerability
formatVulnerability :: VulnerabilityMatch -> T.Text
formatVulnerability match =
    let adv = vmAdvisory match
        dep = vmDependency match
        pkg = vmAffectedPackage match
        
        idLine = "  ⚠️  " <> advId adv <> "\n"
        
        versionLine = case depVersion dep of
            Just ver -> "      Installed version: " <> ver <> "\n"
            Nothing -> case depVersionConstraint dep of
                Just constraint -> "      Version constraint: " <> constraint <> "\n"
                Nothing -> ""
        
        rangesLine = T.concat $ map formatRange (apVersions pkg)
        
        summaryLine = if not (T.null $ advSummary adv)
                     then "      Summary: " <> T.take 100 (advSummary adv) <> "...\n"
                     else ""
        
        aliasesLine = if not (null $ advAliases adv)
                     then "      Aliases: " <> T.intercalate ", " (advAliases adv) <> "\n"
                     else ""
        
        refsLine = if not (null $ advReferences adv)
                  then "      References:\n" <> 
                       T.concat (map (\ref -> "        - " <> refUrl ref <> "\n") 
                                (take 3 $ advReferences adv))
                  else ""
    
    in idLine <> versionLine <> rangesLine <> summaryLine <> aliasesLine <> refsLine

-- | Format version range
formatRange :: VersionRange -> T.Text
formatRange range =
    let rangeText = case (vrIntroduced range, vrFixed range) of
            (Just intro, Just fixed) -> ">= " <> intro <> " && < " <> fixed
            (Just intro, Nothing) -> ">= " <> intro
            (Nothing, Just fixed) -> "< " <> fixed
            (Nothing, Nothing) -> "all versions"
    in "      Vulnerable range: " <> rangeText <> "\n"

-- | Format matches as JSON with pretty printing
formatJSONReport :: [VulnerabilityMatch] -> T.Text
formatJSONReport matches =
    let report = A.object
            [ "summary" A..= A.object
                [ "total_vulnerabilities" A..= length matches
                , "affected_packages" A..= length (nubBy' ((==) `on` (depName . vmDependency)) matches)
                ]
            , "vulnerabilities" A..= map matchToJSON matches
            ]
    in TE.decodeUtf8 $ BL.toStrict $ AP.encodePretty report

-- | Convert match to JSON value
matchToJSON :: VulnerabilityMatch -> A.Value
matchToJSON match =
    let adv = vmAdvisory match
        dep = vmDependency match
        pkg = vmAffectedPackage match
    in A.object
        [ "package" A..= depName dep
        , "advisory_id" A..= advId adv
        , "installed_version" A..= depVersion dep
        , "version_constraint" A..= depVersionConstraint dep
        , "cvss_vector" A..= apCvss pkg
        , "aliases" A..= advAliases adv
        , "summary" A..= advSummary adv
        ]

-- | Remove duplicates (simplified)
nubBy' :: (a -> a -> Bool) -> [a] -> [a]
nubBy' _ [] = []
nubBy' eq (x:xs) = x : nubBy' eq (filter (not . eq x) xs)
