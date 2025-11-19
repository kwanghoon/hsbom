{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Fetcher
    ( fetchAdvisories
    , listAdvisoryFiles
    ) where

import System.Process
import System.Directory
import System.FilePath
import System.IO.Temp
import System.IO (withFile, hFileSize, IOMode(ReadMode))
import Control.Monad (filterM)
import Data.List (sort)

advisoryRepoUrl :: String
advisoryRepoUrl = "https://github.com/haskell/security-advisories.git"

-- | Fetch or update advisory repository
fetchAdvisories :: Maybe FilePath -> Bool -> IO FilePath
fetchAdvisories cacheDirMaybe update = do
    cacheDir <- case cacheDirMaybe of
        Just dir -> return dir
        Nothing -> getTemporaryDirectory >>= \tmp -> return (tmp </> "hsbom-advisories")
    
    let repoPath = cacheDir </> "security-advisories"
    
    exists <- doesDirectoryExist repoPath
    
    if exists
        then do
            if update
                then do
                    putStrLn $ "Updating advisory repository at " ++ repoPath
                    _ <- readProcess "git" ["-C", repoPath, "pull"] ""
                    return ()
                else putStrLn $ "Using cached repository at " ++ repoPath
        else do
            putStrLn $ "Cloning advisory repository to " ++ repoPath
            createDirectoryIfMissing True cacheDir
            _ <- readProcess "git" ["clone", advisoryRepoUrl, repoPath] ""
            return ()
    
    return $ repoPath </> "advisories"

-- | List all advisory markdown files recursively
listAdvisoryFiles :: FilePath -> IO [FilePath]
listAdvisoryFiles advisoriesDir = do
    exists <- doesDirectoryExist advisoriesDir
    if not exists
        then return []
        else do
            allFiles <- findAdvisoryFilesRecursive advisoriesDir
            -- Filter out empty files (size check)
            validFiles <- filterM isValidAdvisoryFile allFiles
            return $ sort validFiles

-- | Recursively find HSEC-*.md files
findAdvisoryFilesRecursive :: FilePath -> IO [FilePath]
findAdvisoryFilesRecursive dir = do
    contents <- listDirectory dir
    let paths = map (dir </>) contents
    
    results <- mapM processPath paths
    return $ concat results
  where
    processPath path = do
        isDir <- doesDirectoryExist path
        if isDir
            then findAdvisoryFilesRecursive path
            else do
                let fileName = takeFileName path
                if "HSEC-" `isPrefixOf` fileName && ".md" `isSuffixOf` fileName
                    then return [path]
                    else return []

-- | Check if file is valid (not empty)
isValidAdvisoryFile :: FilePath -> IO Bool
isValidAdvisoryFile path = do
    exists <- doesFileExist path
    if not exists
        then return False
        else do
            size <- System.Directory.getFileSize path
            return $ size > 0

isPrefixOf :: String -> String -> Bool
isPrefixOf prefix str = take (length prefix) str == prefix

isSuffixOf :: String -> String -> Bool
isSuffixOf suffix str = reverse suffix == take (length suffix) (reverse str)
