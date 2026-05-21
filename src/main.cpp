#include "Index.h"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::vector<std::string> splitKeywords(const std::string& line)
{
    std::vector<std::string> keywords;
    std::stringstream ss(line);
    std::string word;

    while (ss >> word)
    {
        keywords.push_back(word);
    }

    return keywords;
}

static void printHelp()
{
    std::cout << "\nCommands:\n"
              << "  add <docID> <keyword1> <keyword2> ...\n"
              << "  search <keyword>\n"
              << "  delete <docID>\n"
              << "  help\n"
              << "  exit\n\n";
}

int main()
{
    SecureIndex index;

    std::cout << "Dynamic SSE interactive CLI\n";
    std::cout << "Type 'help' to see commands.\n";

    std::string line;

    while (true)
    {
        std::cout << "> ";
        std::getline(std::cin, line);

        if (line.empty())
        {
            continue;
        }

        std::stringstream ss(line);
        std::string command;
        ss >> command;

        if (command == "exit" || command == "quit")
        {
            break;
        }
        else if (command == "help")
        {
            printHelp();
        }
        else if (command == "add")
        {
            int docID;
            ss >> docID;

            std::string remaining;
            std::getline(ss, remaining);

            auto keywords = splitKeywords(remaining);

            if (keywords.empty())
            {
                std::cout << "Error: provide at least one keyword.\n";
                continue;
            }

            index.addDocument(docID, keywords);

            std::cout << "Inserted document " << docID << ".\n";
        }
        else if (command == "search")
        {
            std::string keyword;
            ss >> keyword;

            if (keyword.empty())
            {
                std::cout << "Error: provide a keyword.\n";
                continue;
            }

            auto results = index.search(keyword);

            std::cout << "Results: ";

            if (results.empty())
            {
                std::cout << "{}";
            }
            else
            {
                std::cout << "{ ";
                for (int id : results)
                {
                    std::cout << id << " ";
                }
                std::cout << "}";
            }

            std::cout << '\n';
        }
        else if (command == "delete")
        {
            int docID;
            ss >> docID;

            index.deleteDocument(docID);

            std::cout << "Deleted document " << docID << ".\n";
        }
        else
        {
            std::cout << "Unknown command. Type 'help'.\n";
        }
    }

    return 0;
}